# Post-quantum HTTPS lab server

This is an experimental web server for studying post-quantum TLS on Apple Silicon. It implements a narrow TLS 1.3, QUIC v1, and HTTP stack, including its own cryptographic primitives, in freestanding C11. The server does not link against libc or OpenSSL. It uses a small Darwin-specific runtime with direct syscalls and a single `kqueue` event loop. OpenSSL is used separately for lab credentials and interoperability tests.

**Not for production.** Run it on loopback with disposable lab credentials and no sensitive traffic. See the [security policy](./SECURITY.md) and [project reference](./specifications/overview.md).

## What it serves

The server serves one route, `GET /`, and reports the transport and TLS parameters negotiated for the request. By default it serves HTTP/1.1 over TLS/TCP and HTTP/3 over QUIC/UDP on the same IPv4 loopback port. The TCP response advertises HTTP/3 via `Alt-Svc` when UDP is enabled. There is no plaintext listener or file serving.

Both profiles use TLS 1.3 and `TLS_AES_256_GCM_SHA384`:

| Profile | Key establishment | Server authentication |
| --- | --- | --- |
| Strict (default) | Standalone `MLKEM1024`, required in the initial ClientHello | `mldsa87` with an ML-DSA-87 lab certificate |
| Browser hybrid (`--browser-hybrid`) | `X25519MLKEM768` | `ecdsa_secp384r1_sha384` with a P-384 lab certificate |

The strict profile targets [CNSA 2.0 TLS draft revision 06](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-06). The hybrid profile is an explicit opt-in, not an automatic fallback; its authentication is classical. Neither mode is a claim of regulatory compliance or FIPS validation. QUIC v1 uses its standard AES-128-based Initial and Retry protection, separate from the negotiated TLS suite.

## Run locally

The native build currently checks for **Apple Silicon macOS build `26B131`**. It needs Apple's Command Line Tools, GNU `timeout` on `PATH`, and LLVM **23.1.6** (`LLVM_BIN` overrides the LLVM tool directory). The CC0 Greenfield and NewOS linker sources are included in [src/linker/](./src/linker/); bootstrapping the native linker requires no downloads, `gh`, or repository access. The lab tests also need Python 3 and **OpenSSL 3.5.9 with QUIC support**. Set `OPENSSL` to the executable if it is not at the default Homebrew path and `OPENSSL_ROOT` if its headers and libraries are elsewhere.

Native C builds use strong stack protection with a kernel-seeded, project-owned canary and failure handler, without libc. `make hardening-check` tests canary detection and recoverable I/O failure isolation in normal and LTO builds. See the [runtime reference](./specifications/overview.md#runtime-and-credentials) for the failure policy and limits.

### Try the strict profile

From the project root:

```sh
make milestone6
```

This builds the normal and LTO binaries, creates a temporary lab CA, leaf and certificate revocation list (CRL), and tests HTTP/1.1 and HTTP/3 interoperability on loopback with an OpenSSL-based peer. It cleans up the temporary credentials on exit and does not change system trust. Use `make milestone5` for the TCP HTTPS checks alone.

### Start the server with your own lab credentials

Use an ML-DSA-87 DER leaf certificate issued directly by a disposable ML-DSA-87 lab CA. The leaf needs a `pqc.test` DNS SAN and server-auth usage. You'll also need its matching PEM private key. The server reads a binary credential bundle from standard input:

```sh
make https https-tools &&
  (umask 077; set -C; .build/tls-peer export leaf.der leaf.key > .build/credentials.bin) &&
  .build/macos-arm64/https < .build/credentials.bin
```

The strict listener opens `127.0.0.1:8443`. Pass `--tcp-only` to disable QUIC, or add a port after any flags (`0` selects an ephemeral port). Use a client that supports the exact TLS profile, connects to loopback for `pqc.test`, and validates the certificate against your lab CA. Supply and check a signed CRL for revocation testing.

The export command won't overwrite an existing bundle. The bundle contains an unencrypted private key; keep it private, do not commit it, and remove it when finished.

### Hardware-accelerated AES-GCM

The native Apple Silicon build uses ARM AES instructions (`AESE`/`AESMC`) for AES-128/256 and `PMULL` for GHASH. This also accelerates QUIC Initial protection and header protection. It requires no additional library.

Platform and architecture details stay under [src/shared/arch/](./src/shared/arch/):

- [crypto.h](./src/shared/arch/crypto.h) defines a plain-C interface for AES key expansion, single- and four-block encryption, and GHASH multiplication over single blocks or runs of blocks.
- [macos-arm64/crypto.c](./src/shared/arch/macos-arm64/crypto.c) implements it with ARM intrinsics, available on Apple Silicon including M4.
- [portable/crypto.c](./src/shared/arch/portable/crypto.c) preserves the table-free software implementation for reference tests and other targets.

The build links exactly one backend. There is no runtime dispatch or architecture-conditional preprocessing in shared crypto code. [aes256_gcm.c](./src/shared/crypto/aes256_gcm.c) retains portable counter mode, authentication, length checks and public APIs. Authentication failure still leaves the output untouched. A future target can select the portable backend or supply another implementation of the same interface.

`make crypto-vectors` tests both backends against OpenSSL, including AES-128/256-GCM and QUIC header protection with empty, partial and full blocks, unaligned buffers, in-place operation and forged tags.

Two further optimisations sit on top of the instructions:

- **Key caching.** `aes256_gcm_key()` expands the AES key once and precomputes the GHASH powers H to H⁴ into an `AesGcmKey`. TLS record keys and QUIC packet keys hold one per traffic key. They refresh it on every TLS `KeyUpdate` and QUIC key-phase change. QUIC header-protection keys are expanded once as well. The one-shot `aes256_gcm_seal`/`aes256_gcm_open` wrappers remain, and they wipe their temporary key state.
- **Multi-block processing.** Counter mode encrypts four blocks per call, so the hardware backend interleaves four independent AES pipelines. GHASH combines four blocks with H⁴, H³, H² and H, then does a single reduction. The portable backend implements the same interface serially.

`bash scripts/aes-gcm-bench.sh [macos-arm64|portable] [cached|oneshot]` runs the microbenchmark ([tests/aes-gcm-bench.c](./tests/aes-gcm-bench.c)). It reports the median of five samples. On M4 it measured the following sealing throughput (decimal MB/s, 13-byte AAD, uninstrumented `-O2`; opening is within a few percent):

| Payload | Portable | Hardware, single block, per-call keys | + multi-block | + multi-block and cached keys |
| --- | ---: | ---: | ---: | ---: |
| 64 bytes | 1.07 | 134 | 147 | 732 |
| 1,200 bytes | 1.33 | 720 | 1,362 | 2,276 |
| 16,384 bytes | 1.33 | 847 | 2,580 | 2,673 |

The single-block column comes from a temporary copy of the hardware backend with serial four-block functions. These are crypto microbenchmarks, not end-to-end server throughput.

### Fuzz the parsers and crypto

A dependency-free, coverage-guided fuzzer lives in [tests/fuzz/](./tests/fuzz/). Like the server, it is freestanding with no libc. [engine.c](./tests/fuzz/engine.c) contains the engine, and [targets.c](./tests/fuzz/targets.c) contains 14 targets with built-in seeds:

- **Parsers:** `http1`, `h3-request`, `h3-control`, `tls-hello`, `tls-cert` and `quic-ack`.
- **Stateful drivers:** `tls-tcp` and `quic-conn` interpret the input as a script of operations against a real server connection. They seal records and packets with the server's own keys, so mutations reach the post-handshake states. The QUIC seed runs a full Retry, handshake and HTTP/3 request to the response. `quic-packet` sends raw datagrams to a fresh server, and `quic-frames` sends frames to an established connection at each encryption level.
- **Crypto:** `symmetric` (hashes, HKDF, AES-GCM), `mlkem`, `mldsa` and `curves`. These check round-trip and rejection properties against fixed keys.

The regular fuzz targets build three variants:

- `fuzz-cov` instruments the code with SanitizerCoverage. The engine supplies the callbacks itself, so no runtime library is needed. The server code gets edge and comparison tracing; comparison operands feed a dictionary and a table of recent comparisons. Undefined-behaviour checks (`-fsanitize=undefined,local-bounds,implicit-conversion`) trap in place.
- `fuzz` and `fuzz-lto` are uninstrumented, matching the shipped optimisation levels.

The mutator stacks havoc operations: bit flips, arithmetic, interesting values, block delete, clone, insert and overwrite, dictionary tokens, comparison operands, length-boundary growth, and splicing. Outputs and inputs sit against guard pages with canaries, and each execution has a wall-clock limit. Server randomness comes from a deterministic per-execution stream, so every input replays exactly.

```sh
make fuzz                                   # build all three, then a 5 s self-check run of each
make fuzz-run                               # guided campaign over all targets (TARGET=quic-conn for one)
bash scripts/fuzz.sh list                   # print the target names
FUZZ_JOBS=4 FUZZ_SECONDS=600 bash scripts/fuzz.sh run all
bash scripts/fuzz.sh replay .build/fuzz/crashes/<file>
make fuzz-merge                             # shrink the corpus to coverage-adding inputs
```

The script reads these environment variables:

- `FUZZ_SEED` (default 1; job *n* uses seed + *n*)
- `FUZZ_SECONDS` (default 60)
- `FUZZ_EXECS` (0 means unlimited)
- `FUZZ_TIMEOUT` (per input, in seconds; default 2)
- `FUZZ_JOBS`
- `FUZZ_BINARY` (default `fuzz-cov`)

New inputs go to the corpus in `.build/fuzz/corpus/<target>/`. On a crash, trap, failed property or timeout, the engine leaves the exact input in a shared-memory record. The script copies it to `.build/fuzz/crashes/<target>-<kind>-<hash>` and prints the replay command.

Limits:

- The regular variants do not use AddressSanitizer. Guard pages, canaries and trapping checks do not detect every out-of-bounds access.
- Crypto code gets edge coverage only.
- The engine is single-threaded; parallelism comes from separate processes sharing a corpus directory.

`make sanitizer` builds opt-in runtime, HTTPS, and fuzz variants with a project-owned, libc-free runtime for the pinned Clang ASan ABI subset. The tests cover stack and global redzones, guarded fuzz buffers, and runtime arena lifetimes. `make sanitizer-interop` also checks the instrumented HTTPS server over TCP and QUIC. The [sanitizer milestones](./specifications/sanitizer.md) document coverage, limitations and measurements.

### Try the browser hybrid profile

`make browser-hybrid-lab` starts a loopback listener with temporary credentials and prints the URL and lab root path. For a trusted browser test, use an isolated test system and keep certificate verification enabled. `make browser-hybrid-check` tests the hybrid profile over both transports with OpenSSL; that is not a browser HTTP/3 result. See the [browser interoperability status](./specifications/overview.md#browser-interoperability) for what the browser checks establish.

## Project layout

| Path | Contents |
| --- | --- |
| [src/server/](./src/server/) | Server entry point, TLS handshake and TCP records, QUIC packet handling and recovery, HTTP/1.1 and HTTP/3 handlers. |
| [src/linker/](./src/linker/) | Vendored CC0 linker sources and local bootstrap rules, including the LTO driver and Mach-O audit helper. |
| [src/shared/](./src/shared/) | Arena allocator, I/O interfaces, and bounded connection runtime. |
| [src/shared/arch/](./src/shared/arch/) | Platform interfaces, macOS arm64 startup, syscalls, clocks, entropy and hardware AES/GHASH; portable AES/GHASH reference backend. |
| [src/shared/crypto/](./src/shared/crypto/) | Portable cryptographic logic, including ML-KEM, ML-DSA, AES-GCM orchestration, SHA-384, Keccak, and the hybrid profile's elliptic-curve operations. |
| [scripts/](./scripts/) | Native builds, hosted interoperability checks, browser labs and probes, and cryptographic vector runners. |
| [tests/](./tests/) | Native test programs, the nolibc fuzzer ([tests/fuzz/](./tests/fuzz/)), hosted TLS and QUIC peers, protocol and crypto fixtures, ClientHello tests, and an experimental Chromium client patch. |
| [specifications/](./specifications/) | Project reference, sanitizer measurements, and links to post-quantum migration guidance. |

The [Makefile](./Makefile) lists build and test targets. Generated binaries and dependency caches live under the ignored `.build/` directory.
