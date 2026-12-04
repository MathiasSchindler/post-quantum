import { createCipheriv, createDecipheriv, createHmac } from 'node:crypto';

const maxHello = 32768;

class Reader {
    constructor(bytes) { this.bytes = bytes; this.at = 0; }
    get left() { return this.bytes.length - this.at; }
    take(n) {
        if (n > this.left) throw new Error('truncated TLS or QUIC field');
        const start = this.at;
        this.at += n;
        return this.bytes.subarray(start, this.at);
    }
    int(n) { return this.take(n).readUIntBE(0, n); }
    vector(n) { return this.take(this.int(n)); }
    varint() {
        if (!this.left) throw new Error('missing QUIC variable-length integer');
        const bytes = this.take(1 << (this.bytes[this.at] >> 6));
        let value = BigInt(bytes[0] & 63);
        for (const byte of bytes.subarray(1)) value = (value << 8n) | BigInt(byte);
        return value;
    }
}

function pairs(bytes) {
    if (!bytes.length || bytes.length % 2) throw new Error('invalid TLS list of codepoints');
    const r = new Reader(bytes);
    const values = [];
    while (r.left) values.push(r.int(2));
    return values;
}

function exactVector(r, width) {
    const value = r.vector(width);
    if (r.left) throw new Error('trailing TLS extension data');
    return value;
}

export function decodeHello(message) {
    const r = new Reader(message);
    if (r.int(1) !== 1) throw new Error('first TLS handshake message is not a ClientHello');
    const body = new Reader(exactVector(r, 3));
    const legacyVersion = body.int(2);
    body.take(32);
    body.vector(1);
    const suites = pairs(body.vector(2));
    body.vector(1);
    const extensions = new Reader(body.left ? exactVector(body, 2) : Buffer.alloc(0));
    const result = {
        legacyVersion, suites, versions: [], groups: [], keyShares: [],
        signatures: [], certificateSignatures: null,
    };
    const seen = new Set();
    while (extensions.left) {
        const type = extensions.int(2);
        const data = new Reader(extensions.vector(2));
        if (seen.has(type)) throw new Error(`duplicate TLS extension ${type}`);
        seen.add(type);
        if (type === 43) result.versions = pairs(exactVector(data, 1));
        if (type === 10) result.groups = pairs(exactVector(data, 2));
        if (type === 13) result.signatures = pairs(exactVector(data, 2));
        if (type === 50) result.certificateSignatures = pairs(exactVector(data, 2));
        if (type === 51) {
            const keys = new Reader(exactVector(data, 2));
            while (keys.left) {
                const group = keys.int(2);
                result.keyShares.push({ group, bytes: keys.vector(2).length });
            }
        }
    }
    return result;
}

export function evaluateHello(offer) {
    const share = offer.keyShares.find(key => key.group === 0x0202);
    const checks = [
        ['missing-tls13', 'TLS 1.3 not offered', offer.versions.includes(0x0304)],
        ['missing-suite', 'TLS_AES_256_GCM_SHA384 not offered', offer.suites.includes(0x1302)],
        ['missing-group', 'standalone MLKEM1024 not advertised', offer.groups.includes(0x0202)],
        ['missing-share', 'standalone MLKEM1024 absent from initial key shares', !!share],
        ['invalid-share-size', 'initial MLKEM1024 share is not 1568 bytes', !share || share.bytes === 1568],
        ['missing-signature', 'mldsa87 not offered for CertificateVerify', offer.signatures.includes(0x0906)],
        ['missing-certificate-signature', 'mldsa87 not offered for certificate signatures',
            (offer.certificateSignatures ?? offer.signatures).includes(0x0906)],
    ];
    const blockers = checks.filter(([, , pass]) => !pass).map(([code, reason]) => ({ code, reason }));
    return { status: blockers.length ? 'blocked' : 'eligible', blockers };
}

function completeHello(bytes) {
    if (bytes.length < 4) return null;
    if (bytes[0] !== 1) throw new Error('expected a ClientHello');
    const total = bytes.readUIntBE(1, 3) + 4;
    if (total > maxHello) throw new Error('ClientHello exceeds probe limit');
    return bytes.length < total ? null : decodeHello(bytes.subarray(0, total));
}

export function tcpHello() {
    let wire = Buffer.alloc(0), handshake = Buffer.alloc(0), captured = 0;
    return chunk => {
        captured += chunk.length;
        if (captured > 65536) throw new Error('TCP capture exceeds probe limit');
        wire = Buffer.concat([wire, chunk]);
        while (wire.length >= 5) {
            const size = wire.readUInt16BE(3);
            if (wire[0] !== 22 || size > 16384) throw new Error('invalid plaintext handshake record');
            if (wire.length < 5 + size) break;
            handshake = Buffer.concat([handshake, wire.subarray(5, 5 + size)]);
            wire = wire.subarray(5 + size);
            const hello = completeHello(handshake);
            if (hello) return hello;
        }
        return null;
    };
}

const salt = Buffer.from('38762cf7f55934b34d179ae6a4c80cadccbb7f0a', 'hex');
const hmac = (key, bytes) => createHmac('sha256', key).update(bytes).digest();

function expand(secret, label, size) {
    const name = Buffer.from(`tls13 ${label}`);
    return hmac(secret, Buffer.concat([Buffer.from([0, size, name.length]), name, Buffer.from([0, 1])]))
        .subarray(0, size);
}

function initialKeys(dcid) {
    const secret = expand(hmac(salt, dcid), 'client in', 32);
    return { key: expand(secret, 'quic key', 16), hp: expand(secret, 'quic hp', 16), iv: expand(secret, 'quic iv', 12) };
}

function packetNumber(pn, width, expected) {
    const window = 1n << BigInt(8 * width), half = window >> 1n;
    let candidate = (expected & ~(window - 1n)) | BigInt(pn);
    if (candidate + half <= expected && candidate + window < (1n << 62n)) candidate += window;
    else if (candidate > expected + half && candidate >= window) candidate -= window;
    return candidate;
}

function initialPayload(packet, pnAt, keys, expected) {
    const mask = createCipheriv('aes-128-ecb', keys.hp, null).setAutoPadding(false)
        .update(packet.subarray(pnAt + 4, pnAt + 20));
    const first = packet[0] ^ (mask[0] & 15);
    const width = (first & 3) + 1;
    const header = Buffer.from(packet.subarray(0, pnAt + width));
    header[0] = first;
    for (let i = 0; i < width; ++i) header[pnAt + i] ^= mask[i + 1];
    const pn = packetNumber(header.readUIntBE(pnAt, width), width, expected);
    const nonce = Buffer.from(keys.iv);
    for (let i = 0n; i < 8n; ++i) nonce[11 - Number(i)] ^= Number((pn >> (8n * i)) & 255n);
    const aead = createDecipheriv('aes-128-gcm', keys.key, nonce);
    aead.setAAD(header);
    aead.setAuthTag(packet.subarray(-16));
    const body = aead.update(packet.subarray(header.length, -16));
    try {
        return { pn, data: Buffer.concat([body, aead.final()]) };
    } catch (error) {
        throw new Error('QUIC Initial did not authenticate', { cause: error });
    }
}

function cryptoFrames(data, write) {
    const r = new Reader(data);
    while (r.left) {
        const type = r.varint();
        if (type === 0n || type === 1n) continue;
        if (type === 6n) {
            const offset = r.varint(), size = r.varint();
            if (offset > BigInt(maxHello) || size > BigInt(maxHello) - offset) {
                throw new Error('QUIC CRYPTO exceeds probe limit');
            }
            write(Number(offset), r.take(Number(size)));
        } else if (type === 2n || type === 3n) {
            r.varint();
            r.varint();
            const ranges = r.varint();
            r.varint();
            if (ranges > BigInt(Math.floor(r.left / 2))) throw new Error('truncated QUIC ACK ranges');
            for (let i = 0n; i < ranges * 2n; ++i) r.varint();
            if (type === 3n) for (let i = 0; i < 3; ++i) r.varint();
        } else {
            throw new Error(`unexpected QUIC Initial frame ${type}`);
        }
    }
}

// Independently remove QUIC v1 Initial protection and reorder only CRYPTO bytes.
export function quicHello() {
    let cid, keys, expected = 0n, contiguous = 0, captured = 0;
    const bytes = Buffer.alloc(maxHello), received = new Uint8Array(maxHello);
    return datagram => {
        captured += datagram.length;
        if (captured > 131072) throw new Error('QUIC capture exceeds probe limit');
        const r = new Reader(datagram);
        while (r.left) {
            const start = r.at;
            const flags = r.int(1);
            if ((flags & 0x80) === 0 || r.int(4) !== 1) return null;
            const type = (flags >> 4) & 3;
            const dcid = r.vector(1), scid = r.vector(1);
            if (dcid.length > 20 || scid.length > 20 || type === 3) return null;
            if (type === 0) {
                const token = r.varint();
                if (token > BigInt(r.left)) throw new Error('truncated QUIC Initial token');
                r.take(Number(token));
            }
            const length = r.varint();
            if (length > BigInt(r.left)) throw new Error('truncated QUIC packet');
            const pnAt = r.at - start, end = r.at + Number(length);
            r.take(Number(length));
            if (type !== 0 || length < 20n || dcid.length < 8) continue;
            if (!cid) { cid = Buffer.from(dcid); keys = initialKeys(cid); }
            if (!dcid.equals(cid)) continue;
            const { pn, data } = initialPayload(datagram.subarray(start, end), pnAt, keys, expected);
            if (pn >= expected) expected = pn + 1n;
            cryptoFrames(data, (offset, chunk) => {
                for (let i = 0; i < chunk.length; ++i) {
                    const at = offset + i;
                    if (received[at] && bytes[at] !== chunk[i]) throw new Error('conflicting QUIC CRYPTO bytes');
                    received[at] = 1;
                    bytes[at] = chunk[i];
                }
                while (contiguous < maxHello && received[contiguous]) ++contiguous;
            });
            const hello = completeHello(bytes.subarray(0, contiguous));
            if (hello) return hello;
        }
        return null;
    };
}
