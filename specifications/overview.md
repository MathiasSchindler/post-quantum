# Project reference

This server is a loopback-only experiment in post-quantum HTTPS. It implements a restricted TLS 1.3, QUIC v1 and HTTP stack in freestanding C11 on Apple Silicon. See the [README](../README.md) for running it and the [security policy](../SECURITY.md) for lab-use restrictions.

## TLS profiles

Both profiles negotiate only TLS 1.3 with `TLS_AES_256_GCM_SHA384` (`0x1302`). Each requires its selected group in `supported_groups` and a matching key share in the initial ClientHello. It also requires the profile's signature scheme in `signature_algorithms` and, if present, `signature_algorithms_cert`. There is no TLS `HelloRetryRequest`, PSK authentication, session resumption, or 0-RTT.

| Profile | Key establishment | `CertificateVerify` and lab certificate |
| --- | --- | --- |
| Strict (default) | Standalone `MLKEM1024` (`0x0202`) | Pure `mldsa87` (`0x0906`); ML-DSA-87 leaf signed by an ML-DSA-87 lab CA |
| Hybrid (`--browser-hybrid`) | `X25519MLKEM768` (`0x11ec`) | `ecdsa_secp384r1_sha384` (`0x0503`); P-384 leaf signed with ECDSA/SHA-384 in the lab |

The strict profile targets [CNSA 2.0 TLS draft -06](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-06), with [TLS 1.3 (RFC 9846)](https://www.rfc-editor.org/rfc/rfc9846.html), [standalone ML-KEM draft -11](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mlkem-11), [TLS ML-DSA draft -06](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-06), [CNSA PKIX draft -07](https://datatracker.ietf.org/doc/html/draft-jenkins-cnsa2-pkix-profile-07) and [ML-DSA in X.509 (RFC 9881)](https://www.rfc-editor.org/rfc/rfc9881.html) as references. These draft pins identify the target, not a compliance claim.

The hybrid profile uses the [hybrid key exchange in RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) with classical authentication. It is an explicit opt-in, not a fallback or a CNSA 2.0 profile. The [NSA migration advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) and [BSI migration guidance](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Krypto/Leitlinie-Umstellung-PQC.html) provide context; they do not certify either profile.

[QUIC v1 packet protection (RFC 9001)](https://www.rfc-editor.org/rfc/rfc9001.html) uses HKDF-SHA-256 and AES-128-GCM with AES-128 header protection for Initial packets, and fixed AES-128-GCM parameters for Retry integrity. Initial keys are publicly derivable, and Retry integrity does not authenticate the server. Handshake and 1-RTT packet protection use the negotiated TLS suite, as do protected TLS/TCP records.

## Transport and application limits

Both listeners bind `127.0.0.1`. They share port `8443` in strict mode or `8444` in hybrid mode unless a port is supplied; `0` selects an ephemeral port. The default configuration requires both binds to succeed. `--tcp-only` disables UDP and suppresses `Alt-Svc`. This is transport selection, not a change to the TLS profile.

| | HTTP/1.1 over TLS/TCP | HTTP/3 over QUIC/UDP |
| --- | --- | --- |
| ALPN | Accepts `http/1.1` or an absent ALPN extension | Requires `h3` |
| Active connections | 8 | 4 |
| Request input | At most 8 KiB of headers | At most 8 KiB on the request stream; 1 KiB per supported unidirectional stream |
| Timeouts | 3 s handshake, 2 s request headers, 1 s close grace period | 5 s handshake, 10 s established idle timeout |

Both transports serve one bodyless `GET /` per connection. The request authority is `pqc.test`; the hybrid profile also accepts `localhost` and `127.0.0.1`. An explicit authority port must match the listener. The response is plain text, reports the actual transport, TLS parameters and ALPN, and uses `Cache-Control: no-store`. The server does not serve files, plaintext HTTP, or HTTP/2.

The [QUIC transport](../src/server/quic.h) validates a short-lived, address- and connection-ID-bound Retry token before allocating a connection or sending the certificate flight. It caps outbound UDP datagrams at 1,200 bytes and uses bounded reassembly, ACK ranges, loss recovery, pacing, and key phases. It does not support IPv6, connection migration, NAT rebinding, path-MTU discovery, or general stream multiplexing. [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html) requires a FIN-terminated request; [QPACK](https://www.rfc-editor.org/rfc/rfc9204.html) supports static references and literals, including Huffman strings, but has no dynamic table.

## Runtime and credentials

The native build bootstraps its linker from the vendored CC0
[Greenfield and NewOS source subsets](../src/linker/README.md). Linker bootstrapping
does not download sources or require authenticated access to another repository.

The [TLS handshake engine](../src/server/tls.h) serves both transports. The [TCP adapter](../src/server/tls_tcp.h) owns record framing, partial writes and TLS `KeyUpdate`; QUIC carries raw TLS handshake messages in CRYPTO frames and manages its own packet key phases. Application requests are processed only after the client `Finished` verifies. The TCP record layer limits usage to 2^24 records per traffic key.

A single `kqueue` event loop owns the [runtime](../src/shared/runtime.h). The page-rounded runtime allocation bounds the TCP connection arenas, connection and completion slots, and shared scratch space. It does not include static QUIC slots, stack use, or kernel socket buffers. The [I/O interface](../src/shared/io.h) keeps operation buffers live until completion; arena rewind and connection release wipe reclaimed bytes.

The native binary has no explicit dylib dependencies or unresolved runtime symbols. It still uses the macOS loader and relies on Darwin syscalls, which do not form a stable application ABI. The native build therefore checks the tested OS build and toolchain. The [platform entropy source](../src/shared/arch/macos-arm64/platform.c) uses kernel `getentropy` and fails closed without a fallback seed.

All native C units use `-fstack-protector-strong`. Before C entry, the assembly startup preserves the process arguments and calls a [project-owned initializer](../src/shared/arch/macos-arm64/stack.c) that seeds the stack guard directly from kernel entropy. The initializer and failure handler are not stack-protected themselves. An entropy failure stops startup; a detected canary mismatch writes a diagnostic and exits immediately. These hooks do not require libc.

Recoverable TCP transfer failures close only the affected connection. Admission or connection-I/O capacity exhaustion refuses the affected client, and socket-close errors are reported without terminating other connections. Known transient accept and UDP receive failures, including kernel resource exhaustion, rearm the listener after a 100 ms backoff while other I/O continues. Failed UDP sends are reported and dropped; QUIC's loss timer handles retransmission where required. Startup failures, unrecoverable listener errors, and broken queue or transfer invariants remain fatal.

The server reads one DER leaf certificate (up to 16 KiB) and its matching private key from a binary bundle on stdin. Startup checks the relevant DER algorithm identifiers and that the key matches the leaf. The client, not the server, validates the path to the lab root, the name or IP against the certificate SAN, and revocation when configured. The lab test fixture publishes a signed CRL on a separate loopback listener. Treat the credential bundle as an unencrypted private key and keep the lab root out of ordinary trust stores.

## Verification

| Check | What it covers |
| --- | --- |
| `make crypto-vectors` | Pinned NIST ACVP cases for ML-KEM and ML-DSA, plus cross-checks with OpenSSL. The portable and Apple Silicon AES/GHASH backends both run AES-GCM and header-protection checks. |
| `make milestone5` | Strict HTTP/1.1 over TLS/TCP against OpenSSL, including protocol rejection, certificate failures, and progress alongside stalled connections. |
| `make milestone6` | Strict HTTP/3 against an OpenSSL-based peer, QUIC vectors, packet loss and reordering, and same-origin TCP fallback without a profile change. |
| `make browser-hybrid-check` | The exact hybrid profile over HTTP/1.1 and HTTP/3 against OpenSSL. It does not use a browser. |
| `make fuzz` | A short self-check of the freestanding fuzz harnesses, including stateful TLS/TCP and QUIC targets. The coverage build includes trapping undefined-behavior checks. |
| `make hardening-check` | Normal and LTO stack-canary detection probes and injected network/resource failures, including retry backoff and an independent client's authenticated HTTP response. |
| `make sanitizer` | Stack, global, and arena fault probes in normal and LTO builds, plus a bounded fuzz smoke run with the [freestanding ASan runtime](./sanitizer.md). |
| `make sanitizer-interop` | Strict TLS/TCP and QUIC interoperability with both instrumented server builds. |

The interoperability checks exercise normal and LTO binaries. Build checks verify signed arm64 PIEs, W^X, and the absence of explicit dylib imports and unresolved references.

## Browser interoperability

`make browser-probe` records ClientHello offers on TCP and forced QUIC. The probe distinguishes advertised groups from initial shares and does not complete a handshake, change trust, or test ordinary `Alt-Svc` discovery.

| Client or fixture | What the available evidence shows |
| --- | --- |
| Chrome `158.0.8127.108` and Edge Canary `160.0.4442.0` | Stock offers lack standalone `MLKEM1024` on TCP and forced QUIC. With the CNSA preset, both advertise it but still omit the initial share. The recorded QUIC offers also lack `mldsa87`. |
| Safari `27.2` | The recorded TCP offer includes the hybrid share but lacks standalone `MLKEM1024` and the `mldsa87` signature scheme. There is no Safari QUIC result. |
| [Controlled Chromium patch](../tests/chromium-cnsa-lab.patch) | `make chromium-patch-check` checks that the patch applies to its pinned Chromium sources. That is not a compiled-client or navigation result. |
| Hybrid browser lab | A recorded Chrome navigation shows the hybrid tuple over HTTP/1.1. The certificate trust setup is not documented for that result. Browser HTTP/3 and ordinary `Alt-Svc` discovery are unverified. |

The strict profile has verified OpenSSL interoperability, not verified browser interoperability. Use `make browser-hybrid-lab` for an isolated hybrid browser test with certificate verification enabled. An eligible ClientHello, a verified TCP navigation, and a verified HTTP/3 navigation are distinct results.

## Assurance and limits

The code uses fixed buffer and connection limits, kernel entropy, and explicit wiping of selected secret and scratch buffers. AES-GCM does not release plaintext on tag failure. These safeguards and the test suite do not establish memory safety or constant-time execution.

Stack canaries detect some stack overwrites, not arbitrary memory corruption. The regular fuzz builds do not use AddressSanitizer; the opt-in freestanding sanitizer provides partial memory-access coverage in testing. Protocol parsing and signing share a process, and unrecoverable backend errors or broken internal invariants terminate that process. The implementation is for disposable lab credentials and traffic only. It is not a FIPS-validated module, a compliance certification, or a security guarantee.
