#include "quic_wire.h"
#include "quic_recovery.h"
#include "h3.h"
#include "crypto/quic_crypto.h"
#include "crypto-fixture.h"

#include <stdio.h>
#include <stdlib.h>

static void check(bool valid, const char *why)
{
    if (valid) return;
    fprintf(stderr, "FAIL: %s\n", why);
    exit(1);
}

static void recovery(void)
{
    QuicRecovery r;
    quic_recovery_init(&r);
    check(!quic_seen(&r, QUIC_APP, 5) && !quic_seen(&r, QUIC_APP, 3) && quic_seen(&r, QUIC_APP, 3),
          "out-of-order packet and duplicate tracking");
    uint8_t bytes[64], ping = 1;
    QuicWriter w = {bytes, 0, sizeof bytes};
    check(quic_emit_ack(&w, &r.space[QUIC_APP]) && match_hex(bytes, w.len, "02050001000000"),
          "distinct ACK ranges preserve a gap");
    check(quic_queue(&r, QUIC_HANDSHAKE, &ping, 1) &&
          quic_note_sent(&r, QUIC_HANDSHAKE, 0, 1000000, 100, &r.tx[0]), "track the original packet");
    uint64_t timeout = quic_recovery_deadline(&r);
    quic_recovery_tick(&r, timeout);
    check(r.probe && r.in_flight == 100 && r.tx[0].state == Q_PENDING, "PTO retains original flight accounting");
    check(quic_note_sent(&r, QUIC_HANDSHAKE, 1, timeout, 100, &r.tx[0]) &&
          !r.probe && r.in_flight == 200, "account for both transmissions");
    r.space[QUIC_HANDSHAKE].tx_next = 2;
    uint8_t ack[] = {0, 0, 0, 0};
    TlsSpan input = {ack, sizeof ack};
    check(quic_read_ack(&r, QUIC_HANDSHAKE, timeout + 1000000, &input, false) &&
          r.in_flight == 100 && r.tx[0].state == Q_FREE, "ACK of original retires payload, not the probe packet");
    ack[0] = 1;
    input = (TlsSpan){ack, sizeof ack};
    check(quic_read_ack(&r, QUIC_HANDSHAKE, timeout + 2000000, &input, false) &&
          r.in_flight == 0 && !quic_recovery_deadline(&r), "duplicates drain independently");

    check(quic_queue(&r, QUIC_HANDSHAKE, &ping, 1) &&
          quic_note_sent(&r, QUIC_HANDSHAKE, 2, timeout + 3000000, 100, &r.tx[0]),
          "track a later handshake packet");
    size_t cwnd = r.cwnd;
    r.space[QUIC_HANDSHAKE].tx_next = 6;
    ack[0] = 5;
    input = (TlsSpan){ack, sizeof ack};
    check(quic_read_ack(&r, QUIC_HANDSHAKE, timeout + 4000000, &input, false) &&
          r.tx[0].state == Q_PENDING && !r.in_flight && r.cwnd < cwnd, "packet threshold triggers congestion loss");
    puts("PASS: ACK ranges, distinct probe accounting, and congestion loss recovery");
}

int main(void)
{
    QuicId cid = {.len = 8}, scid = {.len = 8}, none = {0};
    QuicKeys read, write;
    uint8_t bytes[QUIC_MTU], secret[32], sample[16], mask[16];
    check(decode_hex(cid.bytes, cid.len, "8394c8f03e515708") &&
          decode_hex(scid.bytes, scid.len, "f067a5502a4262b5"), "RFC 9001 appendix connection IDs");
    quic_initial_secret(secret, cid.bytes, cid.len);
    check(match_hex(secret, 32, "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"),
          "RFC 9001 A.1 initial secret");
    quic_initial_keys(&read, &write, &cid);
    check(match_hex(read.key, 16, "1f369613dd76d5467730efcbe3b1a22d") &&
          match_hex(read.iv, 12, "fa044b2f42a3fd3b46fb255c") &&
          match_hex(read.hp, 16, "9f50449e04a0e810283a1e9933adedd2") &&
          match_hex(write.key, 16, "cf3a5331653c364c88f0f379b6067e37") &&
          match_hex(write.iv, 12, "0ac1493ca1905853b0bba03e") &&
          match_hex(write.hp, 16, "c206b8d9b9f0f37644430b490eeaa314"), "RFC 9001 A.1 both directional key sets");
    check(decode_hex(sample, sizeof sample, "2cd0991cd25b0aac406a5816b6394100"), "known header sample");
    quic_header_mask(mask, write.hp, true, sample);
    const uint8_t expected[] = {0x2e,0xc0,0xd8,0x35,0x6a};
    for (size_t i = 0; i < sizeof expected; ++i) check(mask[i] == expected[i], "RFC 9001 A.3 header mask");
    static const char packet[] =
        "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
        "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
        "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
        "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
        "2158407dd074ee";
    size_t n = (sizeof packet - 1) / 2, aad;
    uint64_t pn;
    QuicHeader head;
    TlsSpan frames;
    check(decode_hex(bytes, n, packet) && quic_header(bytes, n, &head) &&
          quic_unprotect(bytes, &head, &write, 0, &pn, &aad) && pn == 1 &&
          quic_decrypt(bytes, &head, &write, pn, aad, &frames) &&
          match_hex(frames.p, frames.n,
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"
            "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"
            "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304"),
          "RFC 9001 A.3 whole protected Initial packet");
    n = quic_retry_packet(bytes, &cid, &none, &scid, (const uint8_t *)"token", 5);
    check(match_hex(bytes, n, "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba"),
          "RFC 9001 A.4 Retry integrity");
    uint8_t headers[] = {1, 13, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 0x86, 0xaf,0xb1,0x17,0x49,0x50,0x9f};
    check(h3_request((TlsSpan){headers, sizeof headers}, 8443, false), "valid QPACK Huffman authority");
    headers[sizeof headers - 1] ^= 1;
    check(!h3_request((TlsSpan){headers, sizeof headers}, 8443, false), "reject malformed QPACK Huffman padding");
    static const uint8_t ip_headers[] = {
        1, 21, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 14, '1','2','7','.','0','.','0','.','1',':','8','4','4','4'
    };
    TlsSpan ip_request = {ip_headers, sizeof ip_headers};
    check(h3_request(ip_request, 8444, true) && !h3_request(ip_request, 8444, false) &&
          !h3_request(ip_request, 8443, true), "HTTP/3 loopback alias is profile- and port-specific");
    puts("PASS: RFC 9001 Initial secrets, AES header protection, encrypted Initial, Retry tag, and QPACK Huffman");
    recovery();
    return 0;
}
