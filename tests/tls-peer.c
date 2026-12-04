#include "tls_tcp.h"
#include "tls_wire.h"
#include "crypto-fixture.h"
#include "crypto/browser_ec.h"
#include "http-response-fixture.h"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <inttypes.h>
#include <libproc.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void check(bool valid, const char *why)
{
    if (valid) return;
    fprintf(stderr, "FAIL: %s\n", why);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void export_credentials(const char *der, const char *pem, bool browser)
{
    FILE *source = fopen(pem, "rb");
    check(source != NULL, "open the offline leaf key");
    EVP_PKEY *key = PEM_read_PrivateKey(source, NULL, NULL, NULL);
    check(fclose(source) == 0, "close the leaf key file");
    uint8_t expanded[MLDSA87_SK_BYTES], cert[TLS_CERT_MAX + 1], header[2];
    size_t n = 0;
    size_t key_len = browser ? P384_KEY_BYTES : sizeof expanded;
    if (browser) {
        BIGNUM *scalar = NULL;
        char group[32];
        check(key && EVP_PKEY_is_a(key, "EC") &&
              EVP_PKEY_get_group_name(key, group, sizeof group, &n) && !strcmp(group, "secp384r1") &&
              EVP_PKEY_get_bn_param(key, "priv", &scalar) &&
              BN_bn2binpad(scalar, expanded, P384_KEY_BYTES) == P384_KEY_BYTES, "export the P-384 leaf key");
        BN_clear_free(scalar);
    } else {
        check(key && EVP_PKEY_is_a(key, "ML-DSA-87") &&
              EVP_PKEY_get_octet_string_param(key, "priv", expanded, sizeof expanded, &n) &&
              n == key_len, "export the expanded ML-DSA-87 leaf key");
    }
    EVP_PKEY_free(key);
    source = fopen(der, "rb");
    check(source != NULL, "open the leaf DER");
    n = fread(cert, 1, sizeof cert, source);
    check(n && n <= TLS_CERT_MAX && feof(source) && !ferror(source), "read the bounded leaf DER");
    check(fclose(source) == 0, "close the leaf DER");
    tls_put16(header, n);
    check(fwrite(header, 1, sizeof header, stdout) == sizeof header &&
          fwrite(cert, 1, n, stdout) == n && fwrite(expanded, 1, key_len, stdout) == key_len &&
          fflush(stdout) == 0, "write the private test fixture");
    OPENSSL_cleanse(expanded, sizeof expanded);
}

typedef struct {
    unsigned key_updates, alert;
    uint8_t client_handshake[SHA384_BYTES], server_handshake[SHA384_BYTES];
    bool client_secret, server_secret;
} Observed;

static void keylog(const SSL *ssl, const char *line)
{
    Observed *seen = SSL_get_app_data(ssl);
    const char *value = strrchr(line, ' ');
    if (!value) return;
    if (strncmp(line, "CLIENT_HANDSHAKE_TRAFFIC_SECRET ", sizeof "CLIENT_HANDSHAKE_TRAFFIC_SECRET " - 1) == 0)
        seen->client_secret = decode_hex(seen->client_handshake, sizeof seen->client_handshake, value + 1);
    if (strncmp(line, "SERVER_HANDSHAKE_TRAFFIC_SECRET ", sizeof "SERVER_HANDSHAKE_TRAFFIC_SECRET " - 1) == 0)
        seen->server_secret = decode_hex(seen->server_handshake, sizeof seen->server_handshake, value + 1);
}

static void observe(int outgoing, int version, int type, const void *buf, size_t length,
                    SSL *ssl, void *arg)
{
    (void)version;
    (void)ssl;
    if (outgoing) return;
    Observed *seen = arg;
    const uint8_t *bytes = buf;
    if (type == TLS_ALERT && length == 2) seen->alert = bytes[1];
    if (type == TLS_HANDSHAKE && length == 5 && bytes[0] == TLS_KEY_UPDATE && bytes[4] == 0)
        ++seen->key_updates;
}

static void address(char host[48], const char *port)
{
    int chars = snprintf(host, 48, "127.0.0.1:%s", port);
    check(chars > 0 && chars < 48 && port[0] && port[strspn(port, "0123456789")] == '\0',
          "numeric loopback port");
}

static void verified_profile(SSL *ssl, bool browser)
{
    int signature = NID_undef;
    long negotiated = SSL_get_negotiated_group(ssl);
    const char *group = negotiated > 0 && negotiated <= INT_MAX ?
                        SSL_group_to_name(ssl, (int)negotiated) : NULL;
    check(SSL_get_verify_result(ssl) == X509_V_OK && SSL_version(ssl) == TLS1_3_VERSION &&
          strcmp(SSL_get_cipher_name(ssl), "TLS_AES_256_GCM_SHA384") == 0 &&
          group && strcmp(group, browser ? "X25519MLKEM768" : "MLKEM1024") == 0 &&
          SSL_get_peer_signature_type_nid(ssl, &signature) == 1 &&
          signature == (browser ? NID_X9_62_id_ecPublicKey : NID_ML_DSA_87),
          "verified the selected TLS version, suite, group and authentication type");
    if (browser)
        check(SSL_get_peer_signature_nid(ssl, &signature) == 1 && signature == NID_sha384,
              "verified SHA-384 ECDSA handshake signature");
}

static void write_tls(SSL *ssl, const void *data, size_t size)
{
    size_t written;
    check(SSL_write_ex(ssl, data, size, &written) == 1 && written == size, "write HTTP request fragment");
}

static void shutdown_tls(SSL *ssl)
{
    int result = SSL_shutdown(ssl);
    if (result == 0) result = SSL_shutdown(ssl);
    check(result == 1 && (SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN), "exchange close_notify alerts");
}

static double monotonic_seconds(void)
{
    struct timespec now;
    check(clock_gettime(CLOCK_MONOTONIC, &now) == 0, "read the monotonic test clock");
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

static void https_request(SSL *ssl, const char *port, const char *mode, bool browser)
{
    const unsigned char *selected;
    unsigned selected_len;
    SSL_get0_alpn_selected(ssl, &selected, &selected_len);
    if (strcmp(mode, "no-alpn") == 0) check(!selected_len, "no ALPN was offered or selected");
    else check(selected_len == 8 && memcmp(selected, "http/1.1", 8) == 0, "server selected HTTP/1.1 ALPN");

    char request[8193];
    bool ip = strcmp(mode, "loopback-ip") == 0;
    bool localhost = strcmp(mode, "localhost") == 0;
    bool wrong_profile = strcmp(mode, "strict-ip-host") == 0;
    const char *authority = ip || wrong_profile ? "127.0.0.1" : localhost ? "LOCALHOST" : "PQC.TEST";
    int n = snprintf(request, sizeof request, "GET / HTTP/1.1\r\nhOsT:\t%s:%s\r\n", authority, port);
    check(n > 0 && (size_t)n < sizeof request, "construct HTTP request line and host");
    size_t size = (size_t)n;
    bool expected = ip || localhost || strcmp(mode, "http") == 0 ||
                    strcmp(mode, "no-alpn") == 0 || strcmp(mode, "boundary") == 0;
    if (strcmp(mode, "boundary") == 0 || strcmp(mode, "oversize") == 0) {
        size_t limit = strcmp(mode, "boundary") == 0 ? 8192u : sizeof request;
        memcpy(request + size, "X-Pad: ", 7);
        size += 7;
        memset(request + size, 'x', limit - size - 4);
        memcpy(request + limit - 4, "\r\n\r\n", 4);
        size = limit;
    } else if (strcmp(mode, "slow-header") == 0) {
        /* Intentionally omit the terminating empty line. */
    } else if (!expected && !wrong_profile) {
        const char *bad = strcmp(mode, "duplicate") == 0 ? "Host: pqc.test\r\n" :
                          strcmp(mode, "body") == 0 ? "Content-Length: 1\r\n" :
                          strcmp(mode, "chunked") == 0 ? "Transfer-Encoding: chunked\r\n" : NULL;
        if (bad) {
            memcpy(request + size, bad, strlen(bad));
            size += strlen(bad);
        } else {
            if (strcmp(mode, "route") == 0) request[4] = '*';
            else {
                check(strcmp(mode, "host") == 0, "known HTTP negative mode");
                request[sizeof "GET / HTTP/1.1\r\nhOsT:\t" - 1] = 'Z';
            }
        }
        memcpy(request + size, "\r\n", 2);
        size += 2;
    } else {
        memcpy(request + size, "\r\n", 2);
        size += 2;
    }

    double start = monotonic_seconds();
    write_tls(ssl, request, 7);
    write_tls(ssl, request + 7, size - 8);
    write_tls(ssl, request + size - 1, 1);
    char body[384], want[512];
    int body_len = expected_connection_body(body, sizeof body, browser, false, selected_len != 0);
    check(body_len > 0 && (size_t)body_len < sizeof body, "format expected connection details");
    int want_len = snprintf(want, sizeof want,
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: %d\r\n"
                            "Connection: close\r\n\r\n%s", body_len, body);
    check(want_len > 0 && (size_t)want_len < sizeof want, "format expected response length");
    char response[sizeof want];
    size_t used = 0, bytes = 0;
    while (SSL_read_ex(ssl, response + used, sizeof response - used, &bytes) == 1) {
        used += bytes;
        check(used < sizeof response, "one bounded response, no second response");
    }
    check(SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN, "HTTPS response ends in authenticated close_notify");
    check(expected ? used == (size_t)want_len && memcmp(response, want, used) == 0 : used == 0,
          "exact HTTP response, or no application bytes for rejected input");
    if (strcmp(mode, "slow-header") == 0)
        check(monotonic_seconds() - start >= 1.5, "incomplete headers survive until the request deadline");
    shutdown_tls(ssl);
    printf("PASS: %s\n", mode);
}

static void bio_send(BIO *bio, const void *data, size_t length)
{
    size_t n;
    check(BIO_write_ex(bio, data, length, &n) == 1 && n == length, "send complete TLS fixture bytes");
}

static void bio_read_exact(BIO *bio, uint8_t *out, size_t length)
{
    while (length) {
        size_t n;
        check(BIO_read_ex(bio, out, length, &n) == 1 && n, "read the expected TLS fixture record");
        out += n;
        length -= n;
    }
}

static void bad_finished(SSL *ssl, const char *host, bool corrupt_tag, Observed *seen)
{
    BIO *net = BIO_new_connect(host), *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
    check(net && in && out && BIO_do_connect(net) == 1, "connect the independent memory-BIO TLS client");
    SSL_set_bio(ssl, in, out);
    uint8_t wire[TLS_WIRE_MAX], payload[4 + SHA384_BYTES];
    uint64_t server_records = 0;
    for (unsigned attempt = 0;; ++attempt) {
        check(attempt < 80, "bounded TLS test driver");
        int result = SSL_connect(ssl);
        size_t count = BIO_ctrl_pending(out);
        check(count <= sizeof wire, "bounded independent client flight");
        if (count) bio_read_exact(out, wire, count);
        if (result == 1) {
            size_t pos = 0;
            bool mutated = false;
            TlsRecordKey key;
            check(seen->client_secret && seen->server_secret, "test-only access to handshake traffic secrets");
            tls_record_key(&key, seen->client_handshake);
            while (count - pos >= TLS_HEADER) {
                size_t len = TLS_HEADER + (size_t)tls_u16(wire + pos + 3);
                check(len <= count - pos, "complete client record");
                if (wire[pos] == TLS_APPLICATION) {
                    if (corrupt_tag) wire[pos + len - 1] ^= 1;
                    else {
                        uint8_t type;
                        size_t size;
                        check(tls_record_open(&key, wire + pos, len, &type, &size) == TLS_OK &&
                              type == TLS_HANDSHAKE && size == sizeof payload &&
                              wire[pos + TLS_HEADER] == TLS_FINISHED, "identify the genuine client Finished");
                        memcpy(payload, wire + pos + TLS_HEADER, sizeof payload);
                        payload[4] ^= 1;
                        tls_record_key(&key, seen->client_handshake);
                        check(tls_record_seal(&key, wire + pos, TLS_HANDSHAKE, payload, sizeof payload) == len,
                              "send an authenticated record with invalid Finished data");
                    }
                    check(!mutated, "single Finished record in the test flight");
                    mutated = true;
                }
                pos += len;
            }
            check(mutated && pos == count, "client emitted a Finished record");
            bio_send(net, wire, count);
            bio_read_exact(net, wire, TLS_HEADER);
            size_t size = tls_u16(wire + 3);
            check(size <= TLS_CIPHERTEXT_MAX, "bounded failure record");
            bio_read_exact(net, wire + TLS_HEADER, size);
            tls_record_key(&key, seen->server_handshake);
            key.sequence = server_records;
            uint8_t type;
            check(tls_record_open(&key, wire, TLS_HEADER + size, &type, &count) == TLS_OK &&
                  type == TLS_ALERT && count == 2 &&
                  wire[TLS_HEADER + 1] == (corrupt_tag ? TLS_BAD_RECORD_MAC : TLS_DECRYPT_ERROR),
                  "peer returned a fatal alert instead of HTTP");
            break;
        }
        check(SSL_get_error(ssl, result) == SSL_ERROR_WANT_READ, "independent TLS client awaits next record");
        if (count) bio_send(net, wire, count);
        bio_read_exact(net, wire, TLS_HEADER);
        size_t size = tls_u16(wire + 3);
        check(size <= TLS_CIPHERTEXT_MAX, "bounded server record");
        if (wire[0] == TLS_APPLICATION) ++server_records;
        bio_read_exact(net, wire + TLS_HEADER, size);
        bio_send(in, wire, TLS_HEADER + size);
    }
    OPENSSL_cleanse(seen, sizeof *seen);
    BIO_free_all(net);
    printf("PASS: %s\n", corrupt_tag ? "bad-tag" : "bad-finished");
}

static void peer(const char *port, const char *mode, bool https, bool browser)
{
    char host[48];
    address(host, port);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    check(ctx != NULL, "initialize OpenSSL client");
    int version = strcmp(mode, "tls12") == 0 ? TLS1_2_VERSION : TLS1_3_VERSION;
    bool browser_offer = browser || strcmp(mode, "browser-offer") == 0;
    const char *groups = strcmp(mode, "hybrid") == 0 ? "SecP384r1MLKEM1024" :
                        strcmp(mode, "classical") == 0 ? "X25519" : browser_offer ? "X25519MLKEM768" : "MLKEM1024";
    if (strcmp(mode, "no-share") == 0) groups = "*X25519:MLKEM1024";
    const char *signatures = browser_offer && strcmp(mode, "wrong-browser-signature") != 0 ? "ecdsa_secp384r1_sha384" :
                             strcmp(mode, "sig") == 0 ? "ecdsa_secp384r1_sha384" : "mldsa87";
    const char *suite = strcmp(mode, "suite") == 0 ? "TLS_AES_128_GCM_SHA256" : "TLS_AES_256_GCM_SHA384";
    if (version == TLS1_2_VERSION) { groups = "P-384"; signatures = "ecdsa_secp384r1_sha384"; }
    check(SSL_CTX_set_min_proto_version(ctx, version) && SSL_CTX_set_max_proto_version(ctx, version) &&
          SSL_CTX_set_ciphersuites(ctx, suite) == 1 && SSL_CTX_set1_groups_list(ctx, groups) == 1 &&
          SSL_CTX_set1_sigalgs_list(ctx, signatures) == 1 && SSL_CTX_set_max_send_fragment(ctx, 512) &&
          (strcmp(mode, "untrusted") == 0 || SSL_CTX_load_verify_file(ctx, "root.pem") == 1),
          "configure the independent TLS profile and trust");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    FILE *file = fopen("public/lab.crl", "rb");
    check(file != NULL, "read the lab certificate status");
    X509_CRL *crl = d2i_X509_CRL_fp(file, NULL);
    check(fclose(file) == 0, "close the CRL");
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    check(crl && X509_STORE_add_crl(store, crl) == 1 &&
          X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_X509_STRICT) == 1,
          "enforce the signed CRL and strict PKIX validation");
    X509_CRL_free(crl);

    SSL *ssl = SSL_new(ctx);
    const char *sni = strcmp(mode, "localhost") == 0 ? "localhost" : "pqc.test";
    const char *name = strcmp(mode, "hostname") == 0 ? "wrong.pqc.test" : sni;
    check(ssl != NULL, "allocate the TLS peer");
    if (strcmp(mode, "loopback-ip") == 0)
        check(X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), "127.0.0.1") == 1,
              "verify the loopback IP SAN without SNI");
    else
        check(SSL_set_tlsext_host_name(ssl, sni) == 1 && SSL_set1_host(ssl, name) == 1,
              "configure TLS peer name");
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    if (https && strcmp(mode, "no-alpn") != 0) {
        static const uint8_t offered[] = "\x02h2\x08http/1.1";
        unsigned length = strcmp(mode, "alpn") == 0 ? 3 : (unsigned)sizeof offered - 1;
        check(SSL_set_alpn_protos(ssl, offered, length) == 0, "configure the client ALPN list");
    }
    Observed seen = {0};
    SSL_set_msg_callback(ssl, observe);
    SSL_set_msg_callback_arg(ssl, &seen);
    if (strcmp(mode, "bad-finished") == 0 || strcmp(mode, "bad-tag") == 0) {
        SSL_set_app_data(ssl, &seen);
        SSL_CTX_set_keylog_callback(ctx, keylog);
        bad_finished(ssl, host, strcmp(mode, "bad-tag") == 0, &seen);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return;
    }
    BIO *bio = BIO_new_connect(host);
    check(bio != NULL, "allocate the TCP transport");
    SSL_set_bio(ssl, bio, bio);
    int result = SSL_connect(ssl);
    if (https && result == 1 && strcmp(mode, "alpn") != 0) {
        verified_profile(ssl, browser);
        https_request(ssl, port, mode, browser);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return;
    }
    if (strcmp(mode, "good") == 0) {
        check(result == 1, "connect using the exact TLS profile");
        verified_profile(ssl, browser);
        const uint8_t sent[] = "milestone-4 TLS-only echo";
        uint8_t reply[sizeof sent];
        size_t bytes = 0, out = 0;
        check(SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED) == 1 &&
              SSL_write_ex(ssl, sent, sizeof sent, &bytes) == 1 && bytes == sizeof sent,
              "send a KeyUpdate followed by protected application bytes");
        while (out < sizeof reply) {
            check(SSL_read_ex(ssl, reply + out, sizeof reply - out, &bytes) == 1 && bytes,
                  "receive the authenticated TLS-only echo");
            out += bytes;
        }
        check(memcmp(reply, sent, sizeof sent) == 0 && seen.key_updates == 1,
              "peer returned a KeyUpdate before its echo under the new key");
        shutdown_tls(ssl);
        puts("PASS: TLSv1.3 TLS_AES_256_GCM_SHA384 MLKEM1024 mldsa87; verified chain, KeyUpdate, echo, close_notify");
    } else {
        check(result <= 0, "off-profile or untrusted connection unexpectedly succeeded");
        if (strcmp(mode, "hostname") == 0)
            check(SSL_get_verify_result(ssl) == X509_V_ERR_HOSTNAME_MISMATCH, "reject the wrong hostname");
        else if (strcmp(mode, "revoked") == 0)
            check(SSL_get_verify_result(ssl) == X509_V_ERR_CERT_REVOKED, "reject the revoked leaf");
        else if (strcmp(mode, "expired") == 0)
            check(SSL_get_verify_result(ssl) == X509_V_ERR_CERT_HAS_EXPIRED, "reject the expired leaf");
        else if (strcmp(mode, "untrusted") == 0)
            check(SSL_get_verify_result(ssl) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
                  "reject the untrusted leaf");
        else
            check(seen.alert == (strcmp(mode, "tls12") == 0 ? TLS_PROTOCOL_VERSION :
                                strcmp(mode, "alpn") == 0 ? TLS_NO_APPLICATION_PROTOCOL : TLS_HANDSHAKE_FAILURE),
                  "receive an explicit off-profile TLS alert");
        printf("PASS: rejected %s\n", mode);
    }
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

static size_t test_hello(uint8_t *out, const uint8_t *ek)
{
    const uint8_t preface[] = {
        3, 3,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 2, 0x13, 2, 1, 0
    };
    const uint8_t extensions[] = {
        0, 43, 0, 3, 2, 3, 4,
        0, 10, 0, 4, 0, 2, 2, 2,
        0, 13, 0, 4, 0, 2, 9, 6
    };
    size_t n = 4;
    memcpy(out + n, preface, sizeof preface);
    n += sizeof preface;
    tls_put16(out + n, sizeof extensions + 10 + MLKEM1024_EK_BYTES);
    n += 2;
    memcpy(out + n, extensions, sizeof extensions);
    n += sizeof extensions;
    tls_put16(out + n, 51);
    tls_put16(out + n + 2, 6 + MLKEM1024_EK_BYTES);
    tls_put16(out + n + 4, 4 + MLKEM1024_EK_BYTES);
    tls_put16(out + n + 6, 0x0202);
    tls_put16(out + n + 8, MLKEM1024_EK_BYTES);
    n += 10;
    memcpy(out + n, ek, MLKEM1024_EK_BYTES);
    n += MLKEM1024_EK_BYTES;
    tls_message(out, TLS_CLIENT_HELLO, n - 4);
    return n;
}

static void malformed_share(const char *port)
{
    char host[48];
    address(host, port);
    BIO *net = BIO_new_connect(host);
    check(net && BIO_do_connect(net) == 1, "connect malformed-share fixture");
    uint8_t ek[MLKEM1024_EK_BYTES], hello[MLKEM1024_EK_BYTES + 128], wire[sizeof hello + TLS_HEADER];
    memset(ek, 0xff, sizeof ek);
    size_t n = test_hello(hello, ek);
    size_t size = tls_record_clear(wire, TLS_HANDSHAKE, hello, 601);
    bio_send(net, wire, size);
    size = tls_record_clear(wire, TLS_HANDSHAKE, hello + 601, n - 601);
    bio_send(net, wire, size);
    bio_read_exact(net, wire, TLS_HEADER + 2);
    check(wire[0] == TLS_ALERT && tls_u16(wire + 3) == 2 && wire[TLS_HEADER + 1] == TLS_ILLEGAL_PARAMETER,
          "invalid ML-KEM key gets a fatal alert before a server flight");
    BIO_free_all(net);
    puts("PASS: malformed-share");
}

static void check_capacity(const char *port)
{
    char host[48];
    address(host, port);
    BIO *peers[9];
    double begin = monotonic_seconds();
    for (size_t i = 0; i < sizeof peers / sizeof peers[0]; ++i) {
        peers[i] = BIO_new_connect(host);
        check(peers[i] && BIO_do_connect(peers[i]) == 1, "connect local stalled peers");
    }
    uint8_t read;
    size_t size;
    check(BIO_read_ex(peers[8], &read, 1, &size) == 0, "excess connection rejected without application data");
    check(monotonic_seconds() - begin < 2,
          "excess connection rejected before handshake deadlines expire");
    check(BIO_read_ex(peers[0], &read, 1, &size) == 0, "stalled connection closed by handshake deadline");
    check(monotonic_seconds() - begin >= 2.5,
          "stalled connection held until expected handshake timeout");
    for (size_t i = 0; i < sizeof peers / sizeof peers[0]; ++i) BIO_free_all(peers[i]);
    puts("PASS: eight stalled peers, ninth rejected, handshake deadline expired");
}

static void check_isolation(const char *port)
{
    char host[48];
    address(host, port);
    BIO *net = BIO_new_connect(host);
    check(net && BIO_do_connect(net) == 1, "connect a peer that stalls before ClientHello");
    const uint8_t partial[] = {TLS_HANDSHAKE, 3};
    bio_send(net, partial, sizeof partial);
    double start = monotonic_seconds();
    peer(port, "http", true, false);
    check(monotonic_seconds() - start < 2, "independent HTTPS connection finishes before the stalled handshake expires");
    BIO_free_all(net);
    puts("PASS: live HTTPS request progresses beside a stalled handshake");
}

static void report_peak_memory(const char *pid_text)
{
    char *end;
    long pid = strtol(pid_text, &end, 10);
    check(end != pid_text && !*end && pid > 0 && pid <= INT_MAX, "valid HTTPS server PID");
    struct rusage_info_v4 usage;
    check(proc_pid_rusage((int)pid, RUSAGE_INFO_V4, (rusage_info_t *)(void *)&usage) == 0 &&
          usage.ri_lifetime_max_phys_footprint > 0, "read the kernel-reported peak physical footprint");
    printf("PEAK_PHYS_BYTES %" PRIu64 "\n", usage.ri_lifetime_max_phys_footprint);
}

static void feed(TlsTcp *tcp, TlsScratch *scratch, const uint8_t *bytes, size_t size)
{
    for (size_t offset = 0; offset < size;) {
        size_t n = size - offset > 11 ? 11 : size - offset;
        check(tls_tcp_feed(tcp, scratch, bytes + offset, n) == n, "feed a fragmented fixture record");
        offset += n;
    }
}

static void drain_flight(TlsTcp *tcp)
{
    size_t size;
    unsigned protected_records = 0;
    const uint8_t *wire = tls_tcp_output(tcp, &size);
    check(size && wire[0] == TLS_HANDSHAKE && wire[5] == TLS_SERVER_HELLO, "ServerHello was queued");
    while (size) {
        if (wire[0] == TLS_APPLICATION) ++protected_records;
        check(tls_tcp_sent(tcp, 2) && tls_tcp_sent(tcp, size - 2), "drain short writes across the flight");
        wire = tls_tcp_output(tcp, &size);
    }
    check(protected_records >= 8 && !tcp->established, "large protected flight does not authenticate the client");
}

static void core_tests(void)
{
    static TlsTcp tcp;
    static TlsScratch scratch;
    static uint8_t leaf[TLS_CERT_MAX], sk[MLDSA87_SK_BYTES], wire[TLS_WIRE_MAX];
    uint8_t header[2], seed[64] = {0}, ek[MLKEM1024_EK_BYTES], dk[MLKEM1024_DK_BYTES];
    uint8_t hello[MLKEM1024_EK_BYTES + 128];
    check(fread(header, 1, sizeof header, stdin) == sizeof header, "load local input fixture");
    size_t length = tls_u16(header);
    check(length && length <= sizeof leaf && fread(leaf, 1, length, stdin) == length &&
          fread(sk, 1, sizeof sk, stdin) == sizeof sk, "load local TLS credential");
    TestRandom random = {seed, 64};
    CryptoRandom rng = {fill_fixture, &random};
    check(mlkem1024_keygen(&scratch.kem, ek, dk, rng), "make a deterministic local key share");
    random.length = 32;
    TlsConfig config = {leaf, length, sk, rng, false, TLS_PROFILE_STRICT, NULL};
    sk[64] ^= 1;
    check(!tls_check_credentials(&config, &scratch), "reject a mismatched fixture signing key");
    sk[64] ^= 1;
    check(tls_check_credentials(&config, &scratch), "intact credentials");
    size_t hello_len = test_hello(hello, ek);

    for (unsigned scenario = 0; scenario < 4; ++scenario) {
        tls_tcp_init(&tcp, &config);
        if (scenario == 0) {
            hello[hello_len - MLKEM1024_EK_BYTES] = 0xff;
            hello[hello_len - MLKEM1024_EK_BYTES + 1] = 0xff;
        }
        feed(&tcp, &scratch, wire, tls_record_clear(wire, TLS_HANDSHAKE, hello, 601));
        check(!tcp.encrypted && !tcp.error, "first ClientHello fragment does not change epochs");
        feed(&tcp, &scratch, wire, tls_record_clear(wire, TLS_HANDSHAKE, hello + 601, hello_len - 601));
        if (scenario == 0) {
            check(tcp.error == TLS_ILLEGAL_PARAMETER && !tcp.established, "reject non-canonical ML-KEM key");
            hello_len = test_hello(hello, ek);
        } else {
            drain_flight(&tcp);
            TlsRecordKey key = tcp.read_key;
            uint8_t finished[4 + SHA384_BYTES] = {0};
            tls_message(finished, TLS_FINISHED, SHA384_BYTES);
            size_t split = scenario == 2 ? 13 : 0;
            if (split) {
                feed(&tcp, &scratch, wire, tls_record_seal(&key, wire, TLS_HANDSHAKE, finished, split));
                check(!tcp.error && !tcp.established && !tcp.app_len, "fragmented Finished is not authenticated yet");
            }
            size_t n = tls_record_seal(&key, wire, scenario == 3 ? TLS_APPLICATION : TLS_HANDSHAKE,
                                       finished + split, sizeof finished - split);
            check(n != 0, "prepare a bounded synthetic peer record");
            if (scenario == 1) wire[n - 1] ^= 1;
            feed(&tcp, &scratch, wire, n);
            uint8_t expected = scenario == 1 ? TLS_BAD_RECORD_MAC :
                               scenario == 2 ? TLS_DECRYPT_ERROR : TLS_UNEXPECTED_MESSAGE;
            check(tcp.error == expected && !tcp.established && !tcp.app_len, "fail closed before valid Finished");
        }
        check(!tls_tcp_send(&tcp, (const uint8_t *)"x", 1), "no app output on a failed connection");
        tls_tcp_wipe(&tcp);
    }
    tls_tcp_init(&tcp, &config);
    uint8_t oversized[] = {TLS_HANDSHAKE, 3, 3, 0x40, 1};
    feed(&tcp, &scratch, oversized, sizeof oversized);
    check(tcp.error == TLS_RECORD_OVERFLOW, "reject oversized plaintext at the header");
    tls_tcp_init(&tcp, &config);
    tls_tcp_eof(&tcp);
    check(tcp.truncated && tcp.read_closed && tcp.write_closed, "report transport EOF without close_notify");
    TlsRecordKey key;
    tls_record_key(&key, seed);
    key.sequence = TLS_RECORD_LIMIT - 1;
    check(tls_record_seal(&key, wire, TLS_APPLICATION, seed, 1) &&
          !tls_record_seal(&key, wire, TLS_APPLICATION, seed, 1), "enforce per-key AES-GCM record budget");
    tls_record_rekey(&key);
    check(key.sequence == 0 && tls_record_seal(&key, wire, TLS_APPLICATION, seed, 1),
          "reset sequence after deriving a fresh traffic key");
    OPENSSL_cleanse(sk, sizeof sk);
    OPENSSL_cleanse(dk, sizeof dk);
    puts("PASS: fragmented ClientHello, malformed share, bad tag, bad Finished, early data, limits and truncation");
}

int main(int argc, char **argv)
{
    check(strstr(OpenSSL_version(OPENSSL_VERSION), "OpenSSL 3.5.9 ") == OpenSSL_version(OPENSSL_VERSION),
          "expected the pinned OpenSSL 3.5.9 peer");
    if (argc == 2 && strcmp(argv[1], "export") == 0) export_credentials("leaf.der", "leaf.key", false);
    else if (argc == 4 && strcmp(argv[1], "export") == 0) export_credentials(argv[2], argv[3], false);
    else if (argc == 4 && strcmp(argv[1], "export-browser") == 0) export_credentials(argv[2], argv[3], true);
    else if (argc == 2 && strcmp(argv[1], "core-tests") == 0) core_tests();
    else if (argc == 3 && strcmp(argv[1], "peak-memory") == 0) report_peak_memory(argv[2]);
    else if (argc == 3) peer(argv[1], argv[2], false, false);
    else if (argc == 4 && strcmp(argv[1], "https") == 0) {
        if (strcmp(argv[3], "capacity") == 0) check_capacity(argv[2]);
        else if (strcmp(argv[3], "isolation") == 0) check_isolation(argv[2]);
        else if (strcmp(argv[3], "malformed-share") == 0) malformed_share(argv[2]);
        else peer(argv[2], argv[3], true, false);
    } else if (argc == 4 && strcmp(argv[1], "https-browser") == 0) peer(argv[2], argv[3], true, true);
    else check(false, "usage: tls-peer export [LEAF.der KEY.pem] | export-browser LEAF.der KEY.pem | core-tests | peak-memory PID | PORT MODE | https|https-browser PORT MODE");
    return 0;
}
