#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "http-response-fixture.h"

static void check(bool valid, const char *why)
{
    if (valid) return;
    fprintf(stderr, "FAIL: %s\n", why);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static const unsigned char alpn[] = {2, 'h', '3'};
static const unsigned char http11[] = {8, 'h','t','t','p','/','1','.','1'};

static int select_h3(SSL *ssl, const unsigned char **out, unsigned char *len,
                     const unsigned char *in, unsigned in_len, void *arg)
{
    (void)ssl;
    (void)arg;
    unsigned char *protocol;
    if (SSL_select_next_proto(&protocol, len, alpn, sizeof alpn, in, in_len) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = protocol;
    return SSL_TLSEXT_ERR_OK;
}

static SSL_CTX *context(bool server, bool quic, bool browser)
{
    SSL_CTX *ctx = SSL_CTX_new(server ? OSSL_QUIC_server_method() : quic ? OSSL_QUIC_client_method() : TLS_client_method());
    check(ctx && SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384") == 1 &&
          SSL_CTX_set1_groups_list(ctx, browser ? "X25519MLKEM768" : "MLKEM1024") == 1 &&
          SSL_CTX_set1_sigalgs_list(ctx, browser ? "ecdsa_secp384r1_sha384" : "mldsa87") == 1,
          "configure the exact QUIC TLS profile");
    if (server) {
        SSL_CTX_set_alpn_select_cb(ctx, select_h3, NULL);
        check(SSL_CTX_use_certificate_file(ctx, "leaf.pem", SSL_FILETYPE_PEM) == 1 &&
              SSL_CTX_use_PrivateKey_file(ctx, "leaf.key", SSL_FILETYPE_PEM) == 1 &&
              SSL_CTX_check_private_key(ctx) == 1 && SSL_CTX_set_num_tickets(ctx, 0) == 1,
              "load the reference server credential");
    } else {
        check(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) &&
              SSL_CTX_set_alpn_protos(ctx, quic ? alpn : http11, quic ? sizeof alpn : sizeof http11) == 0 &&
              SSL_CTX_load_verify_file(ctx, "root.pem") == 1, "configure h3 and private root trust");
        FILE *file = fopen("public/lab.crl", "rb");
        check(file != NULL, "open the lab CRL");
        X509_CRL *crl = d2i_X509_CRL_fp(file, NULL);
        check(fclose(file) == 0, "close the lab CRL");
        X509_STORE *store = SSL_CTX_get_cert_store(ctx);
        check(crl && X509_STORE_add_crl(store, crl) &&
              X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_X509_STRICT),
              "enforce CRL and strict PKIX validation");
        X509_CRL_free(crl);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }
    return ctx;
}

static SSL *control_stream(SSL *conn)
{
    static const uint8_t settings[] = {0, 4, 0};
    SSL *control = SSL_new_stream(conn, SSL_STREAM_FLAG_UNI);
    size_t written;
    check(control && SSL_write_ex(control, settings, sizeof settings, &written) == 1 &&
          written == sizeof settings, "open the HTTP/3 control stream and send SETTINGS");
    return control;
}

static void send_stream(SSL *stream, const uint8_t *data, size_t length)
{
    size_t written;
    check(SSL_write_ex(stream, data, length, &written) == 1 && written == length &&
          SSL_stream_conclude(stream, 0) == 1, "send and finish the HTTP/3 stream");
}

static size_t read_stream(SSL *stream, uint8_t *out, size_t capacity)
{
    size_t used = 0, bytes;
    int rc;
    while ((rc = SSL_read_ex(stream, out + used, capacity - used, &bytes)) == 1) {
        used += bytes;
        check(used < capacity, "bounded HTTP/3 test message");
    }
    check(SSL_get_error(stream, rc) == SSL_ERROR_ZERO_RETURN, "read the complete HTTP/3 stream");
    return used;
}

static SSL *receive_settings(SSL *conn)
{
    SSL *control = SSL_accept_stream(conn, 0);
    uint8_t data[3];
    size_t off = 0, n;
    check(control && SSL_get_stream_id(control) == 3, "accept the server's control stream");
    while (off < sizeof data) {
        check(SSL_read_ex(control, data + off, sizeof data - off, &n) == 1 && n,
              "read the server's HTTP/3 SETTINGS");
        off += n;
    }
    check(data[0] == 0 && data[1] == 4 && data[2] == 0, "server advertises zero-capacity QPACK");
    return control;
}

static const uint8_t request[] = {
    1, 15, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 8, 'p','q','c','.','t','e','s','t'
};
static const uint8_t huffman_request[] = {
    1, 13, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 0x86, 0xaf,0xb1,0x17,0x49,0x50,0x9f
};
static size_t expected_h3_response(uint8_t out[512], bool browser)
{
    char body[384], length[8];
    int n = expected_connection_body(body, sizeof body, browser, true, true);
    check(n >= 64 && (size_t)n < sizeof body, "format expected HTTP/3 connection details");
    int digits = snprintf(length, sizeof length, "%d", n);
    check(digits == 3, "format the expected QPACK content length");
    const uint8_t frames[] = {1, 10, 0, 0, 0xd9, 0xf5, 0xe8, 0x54, 3,
                              (uint8_t)length[0], (uint8_t)length[1], (uint8_t)length[2],
                              0, (uint8_t)(0x40 + ((unsigned)n >> 8)), (uint8_t)n};
    memcpy(out, frames, sizeof frames);
    memcpy(out + sizeof frames, body, (size_t)n);
    return sizeof frames + (size_t)n;
}

static void attach(SSL *ssl, int fd)
{
    BIO *bio = BIO_new_dgram(fd, BIO_CLOSE);
    check(bio != NULL, "attach an independent UDP socket");
    SSL_set_bio(ssl, bio, bio);
}

static void reference_server(void)
{
    SSL_CTX *ctx = context(true, true, false);
    SSL *listener = SSL_new_listener(ctx, 0);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t local_len = sizeof local;
    check(listener && fd >= 0 && bind(fd, (const struct sockaddr *)&local, sizeof local) == 0 &&
          getsockname(fd, (struct sockaddr *)&local, &local_len) == 0, "bind the reference QUIC listener");
    attach(listener, fd);
    check(SSL_listen(listener) == 1, "start the reference QUIC listener");
    printf("PORT %u\n", ntohs(local.sin_port));
    fflush(stdout);
    SSL *conn = SSL_accept_connection(listener, 0);
    check(conn && SSL_set_default_stream_mode(conn, SSL_DEFAULT_STREAM_MODE_NONE), "accept reference QUIC");
    SSL *control = control_stream(conn);
    SSL *stream = NULL;
    for (unsigned i = 0; i < 4; ++i) {
        SSL *incoming = SSL_accept_stream(conn, 0);
        check(incoming != NULL, "accept the next HTTP/3 stream");
        if (SSL_get_stream_type(incoming) == SSL_STREAM_TYPE_BIDI) { stream = incoming; break; }
        SSL_free(incoming);
    }
    check(stream != NULL, "accept the HTTP/3 request stream");
    uint8_t bytes[128];
    check(read_stream(stream, bytes, sizeof bytes) == sizeof request &&
          memcmp(bytes, request, sizeof request) == 0, "reference server received HTTP/3 HEADERS");
    uint8_t response[512];
    send_stream(stream, response, expected_h3_response(response, false));
    check(SSL_shutdown(conn) >= 0, "flush the reference response");
    SSL_free(stream);
    SSL_free(control);
    SSL_free(conn);
    SSL_free(listener);
    SSL_CTX_free(ctx);
}

static uint16_t port_number(const char *text)
{
    char *end;
    unsigned long port = strtoul(text, &end, 10);
    check(end != text && !*end && port && port <= UINT16_MAX, "valid UDP port");
    return (uint16_t)port;
}

static void client(const char *text, bool huffman, const char *rejection, bool browser)
{
    uint16_t port = port_number(text);
    SSL_CTX *ctx = context(false, true, browser);
    SSL *conn = SSL_new(ctx);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    check(conn && fd >= 0 && SSL_set_default_stream_mode(conn, SSL_DEFAULT_STREAM_MODE_NONE),
          "configure the reference QUIC client");
    if (browser)
        check(X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(conn), "127.0.0.1") == 1,
              "verify the QUIC loopback IP SAN without SNI");
    else
        check(SSL_set_tlsext_host_name(conn, "pqc.test") == 1 && SSL_set1_host(conn, "pqc.test") == 1,
              "configure the DNS origin for the reference QUIC client");
    SSL_set_hostflags(conn, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    if (rejection && !strcmp(rejection, "bad-alpn")) {
        static const uint8_t other[] = {2, 'h','2'};
        check(SSL_set_alpn_protos(conn, other, sizeof other) == 0, "offer only unsupported ALPN");
    }
    attach(conn, fd);
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    BIO_ADDR *address = BIO_ADDR_new();
    check(address && BIO_ADDR_rawmake(address, AF_INET, &loopback, sizeof loopback, htons(port)) &&
          SSL_set1_initial_peer_addr(conn, address), "set loopback as initial peer");
    BIO_ADDR_free(address);
    int connected = SSL_connect(conn);
    if (rejection) {
        check(connected != 1, "rejected QUIC connection did not expose a stream");
        if (!strcmp(rejection, "bad-alpn")) {
            SSL_CONN_CLOSE_INFO close;
            check(SSL_get_conn_close_info(conn, &close, sizeof close) == 1 &&
                  (close.flags & SSL_CONN_CLOSE_FLAG_TRANSPORT) && !(close.flags & SSL_CONN_CLOSE_FLAG_LOCAL) &&
                  close.error_code == 0x178, "MANDATORY h3: remote TLS no_application_protocol");
        } else {
            check(SSL_get_verify_result(conn) == X509_V_ERR_CERT_REVOKED, "QUIC client rejects the revoked leaf");
        }
        printf("PASS: QUIC %s rejected\n", rejection);
        SSL_free(conn);
        SSL_CTX_free(ctx);
        return;
    }
    check(connected == 1, "verified QUIC handshake");
    int signature = -1;
    const unsigned char *selected;
    unsigned selected_len;
    SSL_get0_alpn_selected(conn, &selected, &selected_len);
    long group_id = SSL_get_negotiated_group(conn);
    const char *group = SSL_group_to_name(conn, (int)group_id);
    int has_sig = SSL_get_peer_signature_type_nid(conn, &signature);
    check(SSL_get_verify_result(conn) == X509_V_OK && SSL_version(conn) == 1 &&
          selected_len == 2 && memcmp(selected, "h3", 2) == 0 &&
          strcmp(SSL_get_cipher_name(conn), "TLS_AES_256_GCM_SHA384") == 0 &&
          group && strcmp(group, browser ? "X25519MLKEM768" : "MLKEM1024") == 0 &&
          has_sig == 1 && signature == (browser ? NID_X9_62_id_ecPublicKey : NID_ML_DSA_87),
          "verify h3 and the exact TLS algorithms");
    if (browser)
        check(SSL_get_peer_signature_nid(conn, &signature) == 1 && signature == NID_sha384,
              "verify ECDSA with SHA-384");
    SSL *control = control_stream(conn);
    SSL *remote_control = receive_settings(conn);
    if (huffman) check(SSL_key_update(conn, SSL_KEY_UPDATE_REQUESTED) == 1, "request a QUIC key phase update");
    SSL *stream = SSL_new_stream(conn, 0);
    check(stream != NULL, "open an HTTP/3 request stream");
    if (browser) {
        uint8_t ip_request[32] = {1, 0, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 0};
        int size = snprintf((char *)ip_request + 9, sizeof ip_request - 9, "127.0.0.1:%u", port);
        check(size > 0 && (size_t)size < sizeof ip_request - 9, "encode HTTP/3 loopback authority");
        ip_request[1] = (uint8_t)(7 + size);
        ip_request[8] = (uint8_t)size;
        send_stream(stream, ip_request, 9 + (size_t)size);
    } else {
        send_stream(stream, huffman ? huffman_request : request, huffman ? sizeof huffman_request : sizeof request);
    }
    uint8_t bytes[512], response[512];
    size_t n = read_stream(stream, bytes, sizeof bytes);
    check(n == expected_h3_response(response, browser) && !memcmp(bytes, response, n),
          "verified HTTP/3 HEADERS, content length, and connection details");
    printf("PASS: verified HTTP/3 TLSv1.3 TLS_AES_256_GCM_SHA384 %s; SAN and CRL checked\n",
           browser ? "X25519MLKEM768 ecdsa_secp384r1_sha384" : "MLKEM1024 mldsa87");
    if (huffman) puts("PASS: HTTP/3 request across a QUIC key phase update");
    check(SSL_shutdown(conn) >= 0, "initiate QUIC shutdown");
    SSL_free(stream);
    SSL_free(control);
    SSL_free(remote_control);
    SSL_free(conn);
    SSL_CTX_free(ctx);
}

static void tcp(const char *port, bool advertise)
{
    SSL_CTX *ctx = context(false, false, false);
    SSL *ssl = SSL_new(ctx);
    char host[48], request_text[128], expected[512];
    uint16_t number = port_number(port);
    int n = snprintf(host, sizeof host, "127.0.0.1:%u", number);
    check(n > 0 && (size_t)n < sizeof host, "format TCP origin");
    BIO *bio = BIO_new_connect(host);
    check(ssl && bio && SSL_set_tlsext_host_name(ssl, "pqc.test") == 1 && SSL_set1_host(ssl, "pqc.test") == 1,
          "set up TCP verification of same origin");
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    SSL_set_bio(ssl, bio, bio);
    check(SSL_connect(ssl) == 1, "connect to the TCP origin");
    int sig;
    const char *group = SSL_group_to_name(ssl, (int)SSL_get_negotiated_group(ssl));
    check(SSL_get_verify_result(ssl) == X509_V_OK && SSL_version(ssl) == TLS1_3_VERSION &&
          strcmp(SSL_get_cipher_name(ssl), "TLS_AES_256_GCM_SHA384") == 0 &&
          group && !strcmp(group, "MLKEM1024") && SSL_get_peer_signature_type_nid(ssl, &sig) == 1 &&
          sig == NID_ML_DSA_87, "TCP fallback retains the exact TLS tuple");
    n = snprintf(request_text, sizeof request_text, "GET / HTTP/1.1\r\nHost: pqc.test:%u\r\n\r\n", number);
    size_t bytes;
    check(n > 0 && (size_t)n < sizeof request_text && SSL_write_ex(ssl, request_text, (size_t)n, &bytes) == 1 &&
          bytes == (size_t)n, "send TCP request to same origin");
    uint8_t reply[512];
    size_t used = read_stream(ssl, reply, sizeof reply);
    char alt[32] = {0};
    if (advertise) {
        int size = snprintf(alt, sizeof alt, "Alt-Svc: h3=\":%u\"\r\n", number);
        check(size > 0 && (size_t)size < sizeof alt, "format the expected Alt-Svc header");
    }
    char body[384];
    int body_len = expected_connection_body(body, sizeof body, false, false, true);
    check(body_len > 0 && (size_t)body_len < sizeof body, "format expected TCP connection details");
    n = snprintf(expected, sizeof expected,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\n"
                "Content-Length: %d\r\nConnection: close\r\n%s\r\n%s",
                body_len, alt, body);
    check(n > 0 && (size_t)n < sizeof expected && used == (size_t)n && !memcmp(reply, expected, used),
          "TCP connection details and exact Alt-Svc policy");
    check(SSL_shutdown(ssl) == 1, "finish the fallback TCP response");
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

static int bind_local(uint16_t *port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof local;
    check(fd >= 0 && bind(fd, (const struct sockaddr *)&local, len) == 0 &&
          getsockname(fd, (struct sockaddr *)&local, &len) == 0, "bind the local UDP fixture");
    *port = ntohs(local.sin_port);
    return fd;
}

static void relay(uint16_t forward, bool impair)
{
    uint16_t port;
    int front = bind_local(&port), back = -1;
    if (forward) {
        struct sockaddr_in target = {.sin_family = AF_INET, .sin_port = htons(forward),
                                     .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        back = socket(AF_INET, SOCK_DGRAM, 0);
        check(back >= 0 && connect(back, (const struct sockaddr *)&target, sizeof target) == 0,
              "connect UDP relay to the local native endpoint");
    }
    printf("PORT %u\n", port);
    fflush(stdout);
    struct pollfd fds[] = {{front, POLLIN, 0}, {back, POLLIN, 0}};
    uint8_t data[4096], held[4096];
    size_t held_len = 0, initial = 0, before = 0, handshake = 0, dropped = 0, reordered = 0;
    bool retry_seen = false, client_known = false;
    struct sockaddr_in client_addr;
    socklen_t len = sizeof client_addr;
    for (;;) {
        int ready = poll(fds, 2, 200);
        check(ready >= 0, "poll local UDP sockets");
        if (held_len && ready == 0) {
            check(sendto(front, held, held_len, 0, (const struct sockaddr *)&client_addr, len) == (ssize_t)held_len,
                  "flush held handshake packet");
            held_len = 0;
        }
        if (fds[0].revents & POLLIN) {
            ssize_t n = recvfrom(front, data, sizeof data, 0, (struct sockaddr *)&client_addr, &len);
            check(n > 0, "read the client's UDP datagram");
            client_known = true;
            if (!retry_seen) initial += (size_t)n;
            if (back >= 0) check(send(back, data, (size_t)n, 0) == n, "forward client datagram");
        }
        if (!(fds[1].revents & POLLIN)) continue;
        ssize_t n = recv(back, data, sizeof data, 0);
        check(n > 0 && client_known, "read the server UDP datagram");
        if (!retry_seen) {
            before += (size_t)n;
            check((data[0] & 0xf0) == 0xf0 && before <= 3 * initial, "only bounded Retry before address validation");
            retry_seen = true;
            printf("RETRY_BUDGET %zu %zu\n", initial, before);
            fflush(stdout);
        }
        if ((data[0] & 0xf0) == 0xe0) {
            handshake += (size_t)n;
            if (impair && dropped == 0) {
                ++dropped;
                puts("DROPPED_HANDSHAKE");
                fflush(stdout);
                continue;
            }
            if (impair && !reordered && !held_len) {
                held_len = (size_t)n;
                memcpy(held, data, held_len);
                continue;
            }
        }
        check(sendto(front, data, (size_t)n, 0, (const struct sockaddr *)&client_addr, len) == n,
              "forward server datagram");
        if (held_len) {
            check(sendto(front, held, held_len, 0, (const struct sockaddr *)&client_addr, len) == (ssize_t)held_len,
                  "deliver reordered handshake packet");
            held_len = 0;
            ++reordered;
            puts("REORDERED_HANDSHAKE");
            fflush(stdout);
        }
        if (handshake > 3 * initial && (data[0] & 0x80) == 0) {
            puts("PQ_FLIGHT_OVER_INITIAL_BUDGET");
            fflush(stdout);
            handshake = 0;
        }
    }
}

static void unavailable(const char *text, bool advertise)
{
    uint16_t port = port_number(text);
    SSL_CTX *ctx = context(false, true, false);
    SSL *conn = SSL_new(ctx);
    check(conn && SSL_set_tlsext_host_name(conn, "pqc.test") == 1 && SSL_set1_host(conn, "pqc.test") == 1,
          "prepare the unavailable UDP path");
    BIO *net, *drop;
    check(BIO_new_bio_dgram_pair(&net, 32768, &drop, 32768) == 1 &&
          BIO_dgram_set_caps(drop, BIO_DGRAM_CAP_HANDLES_DST_ADDR) == 1,
          "simulate a blocked UDP path to the exact origin");
    SSL_set_bio(conn, net, net);
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    BIO_ADDR *address = BIO_ADDR_new();
    check(address && BIO_ADDR_rawmake(address, AF_INET, &loopback, sizeof loopback, htons(port)) &&
          SSL_set1_initial_peer_addr(conn, address) && SSL_set_blocking_mode(conn, 0),
          "configure the bounded QUIC attempt");
    BIO_ADDR_free(address);
    size_t dropped = 0;
    for (unsigned i = 0; i < 10; ++i) {
        int status = SSL_connect(conn);
        check(status != 1 && SSL_get_error(conn, status) == SSL_ERROR_WANT_READ, "UDP route remains unavailable");
        uint8_t discard[4096];
        size_t n;
        while (BIO_read_ex(drop, discard, sizeof discard, &n) == 1) dropped += n;
        const struct timespec delay = {0, 30000000};
        check(nanosleep(&delay, NULL) == 0, "wait briefly for the blackholed UDP path");
    }
    check(dropped >= 1200, "the attempted QUIC handshake sent datagrams that were dropped");
    SSL_free(conn);
    BIO_free(drop);
    SSL_CTX_free(ctx);
    tcp(text, advertise);
    puts("PASS: same-origin TCP fallback when UDP is blocked, with unchanged TLS profile");
}

int main(int argc, char **argv)
{
    check(strstr(OpenSSL_version(OPENSSL_VERSION), "OpenSSL 3.5.9 ") == OpenSSL_version(OPENSSL_VERSION),
          "expected OpenSSL 3.5.9");
    if (argc == 2 && strcmp(argv[1], "server") == 0) reference_server();
    else if (argc == 2 && !strcmp(argv[1], "blackhole")) relay(0, false);
    else if (argc == 3 && !strcmp(argv[1], "relay")) relay(port_number(argv[2]), true);
    else if (argc == 3 && (!strcmp(argv[1], "client") || !strcmp(argv[1], "browser")))
        client(argv[2], false, NULL, !strcmp(argv[1], "browser"));
    else if (argc == 3 && (!strcmp(argv[1], "bad-alpn") || !strcmp(argv[1], "revoked")))
        client(argv[2], false, argv[1], false);
    else if (argc == 3 && !strcmp(argv[1], "discover")) {
        tcp(argv[2], true);
        client(argv[2], true, NULL, false);
        puts("PASS: TCP Alt-Svc announces the same origin's HTTP/3 listener");
    } else if (argc == 3 && (!strcmp(argv[1], "fallback") || !strcmp(argv[1], "tcp-only")))
        unavailable(argv[2], !strcmp(argv[1], "fallback"));
    else check(false, "usage: quic-peer server|blackhole | client|browser|discover|fallback|tcp-only|relay|bad-alpn|revoked PORT");
    return 0;
}
