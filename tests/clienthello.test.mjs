import assert from 'node:assert/strict';
import { createCipheriv } from 'node:crypto';
import { test } from 'node:test';
import { decodeHello, evaluateHello, quicHello, tcpHello } from '../scripts/clienthello.mjs';

const bytes = (...values) => Buffer.from(values);
const join = (...buffers) => Buffer.concat(buffers);
const uint = (value, n) => {
    const out = Buffer.alloc(n);
    out.writeUIntBE(value, 0, n);
    return out;
};
const vector = (data, n = 2) => join(uint(data.length, n), data);
const list = (...ids) => vector(join(...ids.map(id => uint(id, 2))));
const ext = (id, value) => join(uint(id, 2), vector(value));
const kem = 0x0202, hybrid = 0x11ec, mldsa = 0x0906;

function hello({ groups = [kem], shares = [kem], cert, duplicate = false } = {}) {
    const share = id => join(uint(id, 2), vector(Buffer.alloc(id === kem ? 1568 : 1216)));
    const extensions = [
        ext(43, bytes(2, 3, 4)), ext(10, list(...groups)), ext(13, list(mldsa, 0x0503)),
        ext(51, vector(join(...shares.map(share)))),
    ];
    if (cert) extensions.push(ext(50, list(...cert)));
    if (duplicate) extensions.push(extensions[0]);
    return join(bytes(1), vector(join(
        bytes(3, 3), Buffer.alloc(32), bytes(0), list(0x1302), bytes(1, 0),
        vector(join(...extensions)),
    ), 3));
}

test('reports separate group, initial share, and effective certificate capabilities', () => {
    const full = decodeHello(hello());
    assert.deepEqual(full, {
        legacyVersion: 0x0303, suites: [0x1302], versions: [0x0304], groups: [kem],
        keyShares: [{ group: kem, bytes: 1568 }], signatures: [mldsa, 0x0503], certificateSignatures: null,
    });
    assert.equal(evaluateHello(full).status, 'eligible');
    const advertised = decodeHello(hello({ groups: [hybrid, kem], shares: [hybrid], cert: [0x0503] }));
    assert.deepEqual(evaluateHello(advertised).blockers.map(row => row.code),
        ['missing-share', 'missing-certificate-signature']);
    const hybridOnly = decodeHello(hello({ groups: [hybrid], shares: [hybrid] }));
    assert.equal(evaluateHello(hybridOnly).blockers[0].code, 'missing-group');
});

test('rejects a truncated message or duplicate extensions instead of returning a partial offer', () => {
    const message = hello();
    assert.throws(() => decodeHello(message.subarray(0, -1)), /truncated/);
    assert.throws(() => decodeHello(hello({ duplicate: true })), /duplicate/);
});

test('reassembles a TCP ClientHello split across TLS records and socket reads', () => {
    const record = data => join(bytes(22, 3, 1), vector(data));
    const message = hello();
    const wire = join(record(message.subarray(0, 3)), record(message.subarray(3, 636)), record(message.subarray(636)));
    const feed = tcpHello();
    for (let i = 0; i + 1 < wire.length; ++i) assert.equal(feed(wire.subarray(i, i + 1)), null);
    assert.deepEqual(feed(wire.subarray(-1)), decodeHello(message));
});

const dcid = Buffer.from('8394c8f03e515708', 'hex');
// Client Initial packet keys for this destination ID are from RFC 9001 Appendix A.1.
const key = Buffer.from('1f369613dd76d5467730efcbe3b1a22d', 'hex');
const iv = Buffer.from('fa044b2f42a3fd3b46fb255c', 'hex');
const hp = Buffer.from('9f50449e04a0e810283a1e9933adedd2', 'hex');
const var16 = n => uint(0x4000 | n, 2);

function initial(pn, offset, part) {
    const frames = join(bytes(6), var16(offset), var16(part.length), part, Buffer.alloc(25));
    const prefix = join(bytes(0xc0, 0, 0, 0, 1, dcid.length), dcid, bytes(0, 0), var16(frames.length + 17));
    const header = join(prefix, bytes(pn));
    const nonce = Buffer.from(iv);
    nonce[11] ^= pn;
    const aead = createCipheriv('aes-128-gcm', key, nonce).setAAD(header);
    const protectedPayload = join(aead.update(frames), aead.final(), aead.getAuthTag());
    const wire = join(header, protectedPayload);
    const pnAt = prefix.length;
    const mask = createCipheriv('aes-128-ecb', hp, null).setAutoPadding(false)
        .update(wire.subarray(pnAt + 4, pnAt + 20));
    wire[0] ^= mask[0] & 15;
    wire[pnAt] ^= mask[1];
    return wire;
}

test('removes Initial packet protection and reassembles reordered CRYPTO frames', () => {
    const message = hello();
    const tail = initial(1, 900, message.subarray(900));
    const front = initial(0, 0, message.subarray(0, 900));
    const feed = quicHello();
    assert.equal(feed(tail), null);
    assert.equal(feed(tail), null);
    assert.deepEqual(feed(front), decodeHello(message));
    assert.deepEqual(quicHello()(join(front, tail)), decodeHello(message));
    const damaged = Buffer.from(front);
    damaged[damaged.length - 1] ^= 1;
    assert.throws(() => quicHello()(damaged), /authenticate/);
});
