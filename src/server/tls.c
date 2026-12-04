#include "tls.h"
#include "tls_keys.h"
#include "tls_wire.h"
#include "crypto/internal.h"
#include "crypto/browser_ec.h"

enum {
    SUITE = 0x1302, GROUP = 0x0202, SIGNATURE = 0x0906, TLS13 = 0x0304,
    HYBRID_GROUP = 0x11ec, P384_SIGNATURE = 0x0503,
    EXT_GROUPS = 10, EXT_SIGS = 13, EXT_ALPN = 16, EXT_PSK = 41, EXT_EARLY = 42,
    EXT_VERSIONS = 43, EXT_CERT_SIGS = 50, EXT_SHARE = 51, EXT_QUIC = 57, LIST_LIMIT = 128
};

static const uint8_t http11[] = "http/1.1";
static const uint8_t h3[] = "h3";
typedef struct { TlsSpan session, share, protocol; } Hello;
typedef struct {
    uint16_t group, signature;
    size_t client_share, server_share;
    const char *group_name, *signature_name;
} Algorithms;

static Algorithms selected(TlsProfile profile)
{
    return profile == TLS_PROFILE_BROWSER
        ? (Algorithms){HYBRID_GROUP, P384_SIGNATURE, MLKEM768_EK_BYTES + X25519_BYTES,
                       MLKEM768_CT_BYTES + X25519_BYTES, "X25519MLKEM768", "ecdsa_secp384r1_sha384"}
        : (Algorithms){GROUP, SIGNATURE, MLKEM1024_EK_BYTES, MLKEM1024_CT_BYTES, "MLKEM1024", "mldsa87"};
}

static bool pair_list(TlsSpan data, size_t width, TlsSpan *list)
{
    return tls_vector(&data, width, list) && !data.n && list->n && !(list->n % 2);
}

static bool contains(TlsSpan list, uint16_t value)
{
    for (size_t i = 0; i < list.n; i += 2)
        if (tls_u16(list.p + i) == value) return true;
    return false;
}

static bool read_alpn(TlsSpan ext, TlsSpan protocol, bool *match)
{
    TlsSpan protocols, name;
    if (!tls_vector(&ext, 2, &protocols) || ext.n || !protocols.n) return false;
    while (protocols.n) {
        if (!tls_vector(&protocols, 1, &name) || !name.n) return false;
        if (name.n == protocol.n && crypto_equal_mask(name.p, protocol.p, name.n) == 255)
            *match = true;
    }
    return true;
}

static uint8_t parse_hello(TlsSpan body, Hello *hello, bool http_alpn, const TlsQuic *quic, Algorithms alg)
{
    TlsSpan suites, compression, extensions;
    if (body.n < 2) return TLS_DECODE_ERROR;
    if (tls_u16(body.p) != 0x0303) return TLS_PROTOCOL_VERSION;
    if (!tls_take(&body, 34, NULL) || !tls_vector(&body, 1, &hello->session) ||
        hello->session.n > 32 || !tls_vector(&body, 2, &suites) || suites.n < 2 || suites.n % 2 ||
        !tls_vector(&body, 1, &compression) || !compression.n) return TLS_DECODE_ERROR;
    if (!body.n) return TLS_PROTOCOL_VERSION;
    if (!tls_vector(&body, 2, &extensions) || body.n) return TLS_DECODE_ERROR;

    uint16_t seen[LIST_LIMIT];
    size_t nseen = 0;
    TlsSpan versions = {0}, groups = {0}, sigs = {0}, shares = {0}, cert_sigs = {0};
    bool have_shares = false, have_alpn = false, matching_alpn = false, have_params = false;
    TlsSpan protocol = quic ? (TlsSpan){h3, sizeof h3 - 1} : (TlsSpan){http11, sizeof http11 - 1};
    TlsSpan params;
    while (extensions.n) {
        if (extensions.n < 4 || nseen == LIST_LIMIT) return TLS_DECODE_ERROR;
        uint16_t type = tls_u16(extensions.p);
        for (size_t i = 0; i < nseen; ++i) if (seen[i] == type) return TLS_ILLEGAL_PARAMETER;
        seen[nseen++] = type;
        TlsSpan ext;
        if (!tls_take(&extensions, 2, NULL) || !tls_vector(&extensions, 2, &ext)) return TLS_DECODE_ERROR;
        switch (type) {
        case EXT_VERSIONS:
            if (!pair_list(ext, 1, &versions)) return TLS_DECODE_ERROR;
            break;
        case EXT_GROUPS:
            if (!pair_list(ext, 2, &groups)) return TLS_DECODE_ERROR;
            break;
        case EXT_SIGS:
            if (!pair_list(ext, 2, &sigs)) return TLS_DECODE_ERROR;
            break;
        case EXT_ALPN:
            have_alpn = true;
            if (!read_alpn(ext, protocol, &matching_alpn)) return TLS_DECODE_ERROR;
            break;
        case EXT_QUIC:
            have_params = true;
            params = ext;
            break;
        case EXT_CERT_SIGS:
            if (!pair_list(ext, 2, &cert_sigs)) return TLS_DECODE_ERROR;
            break;
        case EXT_SHARE:
            have_shares = true;
            if (!tls_vector(&ext, 2, &shares) || ext.n) return TLS_DECODE_ERROR;
            break;
        case EXT_EARLY:
            return TLS_UNSUPPORTED_EXTENSION;
        case EXT_PSK:
            if (extensions.n) return TLS_ILLEGAL_PARAMETER;
            break;
        default:
            break;
        }
    }
    if (!contains(versions, TLS13)) return TLS_PROTOCOL_VERSION;
    if (compression.n != 1 || compression.p[0] != 0) return TLS_ILLEGAL_PARAMETER;
    if (!groups.n || !sigs.n || !have_shares) return TLS_MISSING_EXTENSION;
    if (!contains(suites, SUITE) || !contains(groups, alg.group) || !contains(sigs, alg.signature) ||
        (cert_sigs.n && !contains(cert_sigs, alg.signature))) return TLS_HANDSHAKE_FAILURE;
    if ((quic || (http_alpn && have_alpn)) && !matching_alpn) return TLS_NO_APPLICATION_PROTOCOL;
    if (quic && (!have_params || hello->session.n)) return TLS_ILLEGAL_PARAMETER;
    hello->protocol = (quic || http_alpn) && matching_alpn ? protocol : (TlsSpan){0};

    hello->share = (TlsSpan){0};
    nseen = 0;
    while (shares.n) {
        if (shares.n < 4 || nseen == LIST_LIMIT) return TLS_DECODE_ERROR;
        uint16_t group = tls_u16(shares.p);
        for (size_t i = 0; i < nseen; ++i) if (seen[i] == group) return TLS_ILLEGAL_PARAMETER;
        seen[nseen++] = group;
        TlsSpan key;
        if (!tls_take(&shares, 2, NULL) || !tls_vector(&shares, 2, &key) || !key.n)
            return TLS_DECODE_ERROR;
        while (groups.n && tls_u16(groups.p) != group) tls_take(&groups, 2, NULL);
        if (!groups.n) return TLS_ILLEGAL_PARAMETER;
        tls_take(&groups, 2, NULL);
        if (group == alg.group) {
            if (key.n != alg.client_share) return TLS_ILLEGAL_PARAMETER;
            hello->share = key;
        }
    }
    if (!hello->share.n) return TLS_HANDSHAKE_FAILURE;
    return quic ? quic->receive(quic->context, params.p, params.n) : TLS_OK;
}

static bool der_item(TlsSpan *in, uint8_t tag, TlsSpan *body)
{
    if (in->n < 2 || in->p[0] != tag) return false;
    size_t n = in->p[1];
    tls_take(in, 2, NULL);
    if (n & 128) {
        size_t count = n & 127;
        if (!count || count > 3 || count > in->n || !in->p[0]) return false;
        n = 0;
        for (size_t i = 0; i < count; ++i) n = (n << 8) | in->p[i];
        if (n < 128) return false;
        tls_take(in, count, NULL);
    }
    return tls_take(in, n, body);
}

static bool expect_oid(TlsSpan *in, const uint8_t *expected, size_t length)
{
    TlsSpan oid;
    return der_item(in, 0x06, &oid) && oid.n == length && crypto_equal_mask(oid.p, expected, length) == 255;
}

static bool der_algorithm(TlsSpan *in, bool browser, bool public_key)
{
    static const uint8_t mldsa[] = {0x60,0x86,0x48,1,0x65,3,4,3,0x13};
    static const uint8_t ecdsa_sha384[] = {0x2a,0x86,0x48,0xce,0x3d,4,3,3};
    static const uint8_t ec[] = {0x2a,0x86,0x48,0xce,0x3d,2,1};
    static const uint8_t p384[] = {0x2b,0x81,4,0,0x22};
    TlsSpan alg;
    if (!der_item(in, 0x30, &alg)) return false;
    if (!browser) return expect_oid(&alg, mldsa, sizeof mldsa) && !alg.n;
    if (!public_key) return expect_oid(&alg, ecdsa_sha384, sizeof ecdsa_sha384) && !alg.n;
    return expect_oid(&alg, ec, sizeof ec) && expect_oid(&alg, p384, sizeof p384) && !alg.n;
}

static const uint8_t *leaf_public_key(const TlsConfig *cfg)
{
    if (!cfg || !cfg->leaf || !cfg->leaf_len || cfg->leaf_len > TLS_CERT_MAX || !cfg->signing_key)
        return NULL;
    bool browser = cfg->profile == TLS_PROFILE_BROWSER;
    TlsSpan in = {cfg->leaf, cfg->leaf_len}, cert, tbs, signature, version, integer, spki, pk;
    if (!der_item(&in, 0x30, &cert) || in.n || !der_item(&cert, 0x30, &tbs) ||
        !der_algorithm(&cert, browser, false) || !der_item(&cert, 0x03, &signature) || cert.n ||
        (browser ? signature.n < 2 || signature.n > P384_SIG_MAX + 1 : signature.n != MLDSA87_SIG_BYTES + 1) ||
        signature.p[0] ||
        !der_item(&tbs, 0xa0, &version) || !der_item(&version, 0x02, &integer) || version.n ||
        integer.n != 1 || integer.p[0] != 2 || !der_item(&tbs, 0x02, &integer) || !integer.n ||
        !der_algorithm(&tbs, browser, false) || !der_item(&tbs, 0x30, NULL) || !der_item(&tbs, 0x30, NULL) ||
        !der_item(&tbs, 0x30, NULL) || !der_item(&tbs, 0x30, &spki) || !der_algorithm(&spki, browser, true) ||
        !der_item(&spki, 0x03, &pk) || spki.n ||
        pk.n != (browser ? P384_POINT_BYTES + 1 : MLDSA87_PK_BYTES + 1) || pk.p[0])
        return NULL;
    return pk.p + 1;
}

bool tls_check_credentials(const TlsConfig *config, TlsScratch *scratch)
{
    static const char message[] = "pqc lab TLS server key check";
    const uint8_t *pk = leaf_public_key(config);
    if (pk && config->profile == TLS_PROFILE_BROWSER) {
        uint8_t public_key[P384_POINT_BYTES];
        return p384_public(public_key, config->signing_key) &&
               crypto_equal_mask(pk, public_key, sizeof public_key) == 255;
    }
    uint8_t signature[MLDSA87_SIG_BYTES];
    bool valid = false;
    if (pk) {
        bool signed_ok = config->signing_cache
            ? mldsa87_sign_cached(&scratch->dsa, config->signing_cache, signature, config->signing_key,
                                  MLDSA87_SK_BYTES, message, sizeof message - 1, NULL, 0, config->random)
            : mldsa87_sign(&scratch->dsa, signature, config->signing_key, MLDSA87_SK_BYTES,
                           message, sizeof message - 1, NULL, 0, config->random);
        valid = signed_ok &&
                mldsa87_verify(&scratch->dsa, pk, MLDSA87_PK_BYTES, message, sizeof message - 1,
                               NULL, 0, signature, sizeof signature);
    }
    crypto_wipe(signature, sizeof signature);
    return valid;
}

/* RFC 9846 section 7.1. All callers use fixed labels and a 0- or 48-byte context. */
void tls_expand_label(uint8_t *out, size_t length, const uint8_t secret[SHA384_BYTES],
                      const char *label, size_t label_len, const uint8_t *context, size_t context_len)
{
    uint8_t info[2 + 1 + 6 + 32 + 1 + SHA384_BYTES];
    tls_put16(info, length);
    info[2] = (uint8_t)(6 + label_len);
    crypto_copy(info + 3, (const uint8_t *)"tls13 ", 6);
    crypto_copy(info + 9, (const uint8_t *)label, label_len);
    info[9 + label_len] = (uint8_t)context_len;
    crypto_copy(info + 10 + label_len, context, context_len);
    (void)hkdf_sha384_expand(out, length, secret, info, 10 + label_len + context_len);
}

static void transcript_hash(const TlsHandshake *h, uint8_t out[SHA384_BYTES])
{
    Sha384 copy;
    crypto_copy((uint8_t *)&copy, (const uint8_t *)&h->transcript, sizeof copy);
    sha384_final(&copy, out);
}

void tls_handshake_init(TlsHandshake *handshake)
{
    crypto_wipe(handshake, sizeof *handshake);
    sha384_init(&handshake->transcript);
    handshake->phase = TLS_WAIT_HELLO;
}

void tls_handshake_wipe(TlsHandshake *handshake)
{
    crypto_wipe(handshake, sizeof *handshake);
}

static void handshake_secrets(TlsHandshake *h, uint8_t master[SHA384_BYTES], const uint8_t *secret, size_t secret_len)
{
    uint8_t zero[SHA384_BYTES], empty_hash[SHA384_BYTES], digest[SHA384_BYTES];
    uint8_t early[SHA384_BYTES], derived[SHA384_BYTES], handshake[SHA384_BYTES];
    crypto_zero(zero, sizeof zero);
    sha384(NULL, 0, empty_hash);
    hkdf_sha384_extract(zero, sizeof zero, zero, sizeof zero, early);
    TLS_EXPAND(derived, sizeof derived, early, "derived", empty_hash, sizeof empty_hash);
    hkdf_sha384_extract(derived, sizeof derived, secret, secret_len, handshake);
    transcript_hash(h, digest);
    TLS_EXPAND(h->client_handshake, SHA384_BYTES, handshake, "c hs traffic", digest, sizeof digest);
    TLS_EXPAND(h->server_handshake, SHA384_BYTES, handshake, "s hs traffic", digest, sizeof digest);
    TLS_EXPAND(derived, sizeof derived, handshake, "derived", empty_hash, sizeof empty_hash);
    hkdf_sha384_extract(derived, sizeof derived, zero, sizeof zero, master);
    crypto_wipe(early, sizeof early);
    crypto_wipe(derived, sizeof derived);
    crypto_wipe(handshake, sizeof handshake);
}

static void finished_mac(TlsHandshake *h, uint8_t *out, const uint8_t *secret)
{
    uint8_t key[SHA384_BYTES], digest[SHA384_BYTES];
    TLS_EXPAND(key, sizeof key, secret, "finished", NULL, 0);
    transcript_hash(h, digest);
    hmac_sha384(key, sizeof key, digest, sizeof digest, out);
    crypto_wipe(key, sizeof key);
}

static uint8_t build_flight(TlsHandshake *h, const TlsConfig *cfg, TlsScratch *work,
                            const Hello *hello, TlsFlight *out, const TlsQuic *quic, Algorithms alg)
{
    uint8_t *p = out->bytes, *start = p;
    p += 4;
    tls_put16(p, 0x0303);
    p += 2;
    if (!cfg->random.fill || !cfg->random.fill(cfg->random.context, p, 32)) return TLS_INTERNAL_ERROR;
    p += 32;
    *p++ = (uint8_t)hello->session.n;
    crypto_copy(p, hello->session.p, hello->session.n);
    p += hello->session.n;
    tls_put16(p, SUITE);
    p += 2;
    *p++ = 0;
    tls_put16(p, 6 + 8 + alg.server_share);
    tls_put16(p + 2, EXT_VERSIONS);
    tls_put16(p + 4, 2);
    tls_put16(p + 6, TLS13);
    tls_put16(p + 8, EXT_SHARE);
    tls_put16(p + 10, 4 + alg.server_share);
    tls_put16(p + 12, alg.group);
    tls_put16(p + 14, alg.server_share);
    p += 16;
    uint8_t secret[64];
    bool browser = cfg->profile == TLS_PROFILE_BROWSER;
    if (browser) {
        const uint8_t generator[32] = {9};
        uint8_t scalar[32];
        uint8_t status = TLS_INTERNAL_ERROR;
        if (cfg->random.fill(cfg->random.context, scalar, sizeof scalar)) {
            if (!x25519(secret + 32, scalar, hello->share.p + MLKEM768_EK_BYTES))
                status = TLS_ILLEGAL_PARAMETER;
            else if (x25519(p + MLKEM768_CT_BYTES, scalar, generator) &&
                     mlkem768_encaps(&work->kem, p, secret, hello->share.p, MLKEM768_EK_BYTES, cfg->random))
                status = TLS_OK;
        }
        crypto_wipe(scalar, sizeof scalar);
        if (status) { crypto_wipe(secret, sizeof secret); return status; }
    } else if (!mlkem1024_encaps(&work->kem, p, secret, hello->share.p, hello->share.n, cfg->random)) {
        return TLS_INTERNAL_ERROR;
    }
    p += alg.server_share;
    out->hello_len = (size_t)(p - start);
    tls_message(start, TLS_SERVER_HELLO, out->hello_len - 4);
    sha384_update(&h->transcript, start, out->hello_len);

    uint8_t master[SHA384_BYTES];
    handshake_secrets(h, master, secret, browser ? sizeof secret : MLKEM1024_SECRET_BYTES);
    crypto_wipe(secret, sizeof secret);
    size_t alpn_len = hello->protocol.n ? 7 + hello->protocol.n : 0;
    size_t extensions = alpn_len + (quic ? 4 + quic->send_len : 0);
    tls_message(p, TLS_ENCRYPTED_EXTENSIONS, 2 + extensions);
    tls_put16(p + 4, extensions);
    if (alpn_len) {
        tls_put16(p + 6, EXT_ALPN);
        tls_put16(p + 8, 3 + hello->protocol.n);
        tls_put16(p + 10, 1 + hello->protocol.n);
        p[12] = (uint8_t)hello->protocol.n;
        crypto_copy(p + 13, hello->protocol.p, hello->protocol.n);
    }
    if (quic) {
        tls_put16(p + 6 + alpn_len, EXT_QUIC);
        tls_put16(p + 8 + alpn_len, quic->send_len);
        crypto_copy(p + 10 + alpn_len, quic->send, quic->send_len);
    }
    sha384_update(&h->transcript, p, 6 + extensions);
    p += 6 + extensions;

    start = p;
    tls_message(start, TLS_CERTIFICATE, cfg->leaf_len + 9);
    p += 4;
    *p++ = 0;
    tls_put24(p, cfg->leaf_len + 5);
    tls_put24(p + 3, cfg->leaf_len);
    p += 6;
    crypto_copy(p, cfg->leaf, cfg->leaf_len);
    p += cfg->leaf_len;
    tls_put16(p, 0);
    p += 2;
    sha384_update(&h->transcript, start, (size_t)(p - start));

    static const uint8_t context[] = "TLS 1.3, server CertificateVerify";
    uint8_t signed_data[64 + sizeof context + SHA384_BYTES];
    for (size_t i = 0; i < 64; ++i) signed_data[i] = 0x20;
    crypto_copy(signed_data + 64, context, sizeof context);
    transcript_hash(h, signed_data + 64 + sizeof context);
    size_t sig_len;
    if (browser) {
        sig_len = p384_sign(p + 8, cfg->signing_key, signed_data, sizeof signed_data, cfg->random);
    } else {
        bool signed_ok = cfg->signing_cache
            ? mldsa87_sign_cached(&work->dsa, cfg->signing_cache, p + 8, cfg->signing_key,
                                  MLDSA87_SK_BYTES, signed_data, sizeof signed_data, NULL, 0, cfg->random)
            : mldsa87_sign(&work->dsa, p + 8, cfg->signing_key, MLDSA87_SK_BYTES,
                           signed_data, sizeof signed_data, NULL, 0, cfg->random);
        sig_len = signed_ok ? MLDSA87_SIG_BYTES : 0;
    }
    if (!sig_len) {
        crypto_wipe(master, sizeof master);
        return TLS_INTERNAL_ERROR;
    }
    tls_message(p, TLS_CERTIFICATE_VERIFY, 4 + sig_len);
    tls_put16(p + 4, alg.signature);
    tls_put16(p + 6, sig_len);
    sha384_update(&h->transcript, p, 8 + sig_len);
    p += 8 + sig_len;
    tls_message(p, TLS_FINISHED, SHA384_BYTES);
    finished_mac(h, p + 4, h->server_handshake);
    sha384_update(&h->transcript, p, 4 + SHA384_BYTES);
    p += 4 + SHA384_BYTES;

    uint8_t digest[SHA384_BYTES];
    transcript_hash(h, digest);
    TLS_EXPAND(h->client_application, SHA384_BYTES, master, "c ap traffic", digest, sizeof digest);
    TLS_EXPAND(h->server_application, SHA384_BYTES, master, "s ap traffic", digest, sizeof digest);
    crypto_wipe(master, sizeof master);
    out->len = (size_t)(p - out->bytes);
    out->info = (TlsConnectionInfo){"TLS 1.3", "TLS_AES_256_GCM_SHA384",
                                   alg.group_name, alg.signature_name, (const char *)hello->protocol.p};
    return TLS_OK;
}

uint8_t tls_quic_client_hello(TlsHandshake *h, const TlsConfig *cfg, TlsScratch *work,
                              const uint8_t *message, size_t length, TlsFlight *flight, const TlsQuic *quic)
{
    flight->hello_len = flight->len = 0;
    if (h->phase != TLS_WAIT_HELLO || !length || message[0] != TLS_CLIENT_HELLO)
        return TLS_UNEXPECTED_MESSAGE;
    if (length < 4 || length > TLS_HANDSHAKE_MAX || tls_u24(message + 1) != length - 4)
        return TLS_DECODE_ERROR;
    Hello hello;
    if (quic && (!quic->receive || !quic->send || quic->send_len > 256)) return TLS_INTERNAL_ERROR;
    if (!cfg || (cfg->profile != TLS_PROFILE_STRICT && cfg->profile != TLS_PROFILE_BROWSER)) return TLS_INTERNAL_ERROR;
    Algorithms alg = selected(cfg->profile);
    uint8_t status = parse_hello((TlsSpan){message + 4, length - 4}, &hello, cfg->http11_alpn, quic, alg);
    if (status) return status;
    bool canonical = cfg->profile == TLS_PROFILE_BROWSER ? mlkem768_check_ek(hello.share.p, MLKEM768_EK_BYTES)
                                                        : mlkem1024_check_ek(hello.share.p, hello.share.n);
    if (!canonical) return TLS_ILLEGAL_PARAMETER;
    if (!leaf_public_key(cfg)) return TLS_INTERNAL_ERROR;
    sha384_update(&h->transcript, message, length);
    status = build_flight(h, cfg, work, &hello, flight, quic, alg);
    if (status == TLS_OK) h->phase = TLS_WAIT_FINISHED;
    return status;
}

uint8_t tls_client_hello(TlsHandshake *h, const TlsConfig *cfg, TlsScratch *work,
                         const uint8_t *message, size_t length, TlsFlight *flight)
{
    return tls_quic_client_hello(h, cfg, work, message, length, flight, NULL);
}

uint8_t tls_client_finished(TlsHandshake *h, const uint8_t *message, size_t length)
{
    if (h->phase != TLS_WAIT_FINISHED || !length || message[0] != TLS_FINISHED)
        return TLS_UNEXPECTED_MESSAGE;
    if (length != 4 + SHA384_BYTES || tls_u24(message + 1) != SHA384_BYTES) return TLS_DECODE_ERROR;
    uint8_t mac[SHA384_BYTES];
    finished_mac(h, mac, h->client_handshake);
    bool valid = crypto_equal_mask(mac, message + 4, sizeof mac) == 255;
    crypto_wipe(mac, sizeof mac);
    if (!valid) return TLS_DECRYPT_ERROR;
    sha384_update(&h->transcript, message, length);
    crypto_wipe(h->client_handshake, sizeof h->client_handshake);
    crypto_wipe(h->server_handshake, sizeof h->server_handshake);
    h->phase = TLS_ESTABLISHED;
    return TLS_OK;
}
