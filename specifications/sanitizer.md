# Freestanding sanitizer milestones

The goal is useful memory-access diagnostics in the macOS arm64 lab without libc or compiler-rt. [The runtime](../src/sanitizer/asan.c) implements the subset of Clang's ASan ABI emitted by the pinned LLVM 23.1.6 test build. It is not a drop-in replacement for AddressSanitizer and is not linked into the normal server or fuzz binaries.

## Milestones

| Milestone | Status and acceptance criteria |
| --- | --- |
| 1. Native runtime and stack checks | **Complete.** Startup maps shadow before instrumented code runs. Compiler-inserted checks report stack-object overruns and use-after-scope in a standalone fixture. The binary has no explicit dylib dependencies or unresolved symbols. |
| 2. Guarded fuzz buffers and measurements | **Complete.** `fuzz-asan` combines the runtime with the existing coverage and trapping UBSan checks. Negative probes cover both redzones, partial granules, bulk operations and poisoned storage. All built-in seed checks pass. An identical HTTP workload establishes a time and memory baseline. |
| 3. Runtime arenas and integration | **Complete.** Instrumented runtime and HTTPS variants check both scratch and connection arena allocations. Negative probes cover adjacent live allocations, rewind, the full-capacity trailing redzone, connection release, and mapping lifetimes. Positive probes verify wiping and reuse; loopback OpenSSL interoperability covers HTTP/1.1 and HTTP/3. |
| 4. Broader compiler and image coverage | **Complete for the pinned C build.** Normal and LTO fixtures catch overruns of writable globals, constant strings, and dynamic stack allocations, in addition to the static stack probes. The project linker still builds the executable. Stack use-after-return and a coverage-guided LTO fuzz variant remain separate follow-ups. |

## Current implementation

- The compiler emits inline shadow checks for ordinary memory accesses and calls fail-only report helpers on poisoned accesses. Variable-width access callbacks, bulk-memory hooks, stack-shadow stores, and hooks for dynamic stack allocations are also supported. Static stack redzones and use-after-scope instrumentation are enabled; dynamic stack hooks poison padding and redzones and clear their shadow on compiler-emitted cleanup.
- The native assembly entry initializes shadow after seeding the stack canary, then calls Clang's global registrars explicitly. The [build adapter](../scripts/sanitizer-ctors.awk) validates and replaces the emitted initializer slot, retains compiler-generated global descriptors, and places padded string literals in non-coalescing constant data supported by the project linker. LTO variants optimize the combined module before applying the ASan pass.
- The runtime uses the Clang shadow format: one byte describes eight application bytes. A shadow byte is zero for a fully accessible granule, a positive prefix length for a partial granule, or a poison marker. The runtime reserves 128 GiB of lazily backed anonymous virtual address space for a 1 TiB application-address window. It does not allocate 128 GiB of physical memory. A smaller window did not cover high anonymous mappings used by the fuzzer on the checked Darwin build.
- The fuzz harness poisons both guard pages and the gaps around each active guarded span. An end-positioned span starts at an eight-byte boundary so the exact tail fits the shadow format. The existing OS guard pages and canaries remain in place.
- The runtime/server variants start with poisoned arenas, make each exact allocation accessible, preserve alignment, and retain at least one shadow granule between allocations and after the last byte of a full arena. Rewind and release wipe reclaimed bytes before poisoning them. Redzones between allocations count against the arena budget; scratch and connection arenas reserve a separate trailing redzone within the runtime mapping limit. The runtime/server platform hooks refresh shadow on map and poison it on unmap. The fuzzer uses explicit guard poisoning instead of painting shadow for its full corpus reservation.
- The strict server and stateful fuzzer expand the public ML-DSA matrix once from the signing key's `rho`, then reuse the immutable matrix across signing attempts and handshakes. The cache is matched to `rho` before signing; it contains no secret coefficients.
- The sanitizer is fail-fast. A report contains `READ` or `WRITE`, the requested address and width, and the caller return address, followed by exit status 72. Diagnostics use Darwin syscalls. The sanitizer and low-level platform files are not instrumented.

The current build is single-threaded and targets the same Apple Silicon OS build and toolchain as the rest of the lab. It does not instrument kernel accesses through syscalls or implement C++ dynamic-initialization checks, stack use-after-return, non-local unwinding, symbolized stack traces, or leak checks. An instrumented access can still fault at the OS level if its address is unmapped but its shadow is not poisoned. Intra-object overruns and stale pointers into reused storage can escape detection.

## Run and reproduce

```sh
make sanitizer
make sanitizer-interop
```

`make sanitizer` builds and audits the positive and negative probes, `runtime-asan` and `https-asan` (with LTO counterparts), and `fuzz-asan`, then performs a bounded fuzz smoke run. `make sanitizer-interop` also exercises both instrumented HTTPS images against the strict OpenSSL TLS/TCP and QUIC suites. The ordinary server and `make fuzz` variants remain uninstrumented by this sanitizer.

## Measurements

### Fixed fuzz workload

On Apple M4 Max, macOS build `26B131`, LLVM 23.1.6, the two coverage/UBSan variants processed the same 10,000 valid HTTP/1 requests in merge mode. Each measurement round includes three alternating baseline/sanitizer pairs. The medians include startup and harness work; they do not measure server throughput.

| Variant | Wall time | Maximum RSS | Peak physical footprint | Mach-O file size |
| --- | ---: | ---: | ---: | ---: |
| `fuzz-cov` | 1.19 s | 4,636,672 bytes | 3,899,800 bytes | 279,468 bytes |
| `fuzz-asan` (inline checks) | 1.77 s | 5,570,560 bytes | 4,751,864 bytes | 480,732 bytes |

Inline ASan takes **1.49x** as long as `fuzz-cov` on this workload and adds about **0.81 MiB** of peak physical footprint. The sanitizer binary is larger because checks are inlined and the fuzzer retains its public ML-DSA matrix. The workload does not exercise the server's runtime arenas.

To reproduce, build with `make fuzz sanitizer`, then repeat this pair:

```sh
for binary in fuzz-cov fuzz-asan; do
    awk 'BEGIN {
        request = "GET / HTTP/1.1\r\nHost: pqc.test\r\n\r\n"
        printf "mode merge\nseed 1\ntarget http1\ntimeout 2\ninputs\n"
        for (i = 0; i < 10000; ++i) printf "http1 %d\n%s", length(request), request
    }' | timeout -k 2 45 /usr/bin/time -lp ".build/macos-arm64/$binary"
done
```

Both variants should print `MERGE loaded=10000 kept=1` without writing a corpus.

### Strict integration snapshot

The strict TCP suite on the same host reports the following single-run diagnostics for each image. Runtime mapping size includes the page-rounded arena backing but not the sanitizer's shadow mapping. Handshake times and peak physical footprints are integration observations, not benchmark medians.

| Image | Runtime mapping | First handshake | Peak physical footprint |
| --- | ---: | ---: | ---: |
| `https` | 1,114,112 bytes | 1,792 us | 2,343,296 bytes |
| `https-lto` | 1,114,112 bytes | 2,045 us | 2,359,680 bytes |
| `https-asan` | 1,114,112 bytes | 2,344 us | 2,671,024 bytes |
| `https-asan-lto` | 1,114,112 bytes | 4,961 us | 2,703,792 bytes |

Both instrumented and both ordinary images pass strict TCP and QUIC interoperability. The runtime, hardening, and fuzz regression checks also pass.

### Inline ASan, matrix reuse, and parallel fuzzing

The fresh-seed stateful measurements below use the same 8-second budgets and built-in inputs as the earlier outline-ASan baseline. The current build combines inline checks with the reusable ML-DSA matrix; these results do not isolate the contribution of either change.

| Target | Earlier outline-ASan executions | Current executions | Change |
| --- | ---: | ---: | ---: |
| `tls-tcp` | 2,848 | 7,024 | 2.47x |
| `quic-conn` | 848 | 2,656 | 3.13x |

Two parallel workers processed both stateful targets in 8 seconds: 6,992 total mutations versus 3,472 with one worker, or **2.01x** throughput. The built-in `FUZZ_JOBS` runner keeps the campaign corpus under `.build/fuzz/corpus/` between invocations. In the measured reuse pass, it loaded 1,923 records and kept 722; corpus merge reduced the TLS corpus from 856 to 277 files and QUIC from 1,067 to 445 while retaining coverage-adding entries.

To run and compact a parallel campaign:

```sh
FUZZ_BINARY=.build/macos-arm64/fuzz-asan FUZZ_SECONDS=8 FUZZ_JOBS=2 \
    bash scripts/fuzz.sh run tls-tcp quic-conn
FUZZ_BINARY=.build/macos-arm64/fuzz-asan \
    bash scripts/fuzz.sh merge tls-tcp quic-conn
```

### Stateful TLS and QUIC fuzzing

The inline `fuzz-asan` campaigns give `tls-tcp` and `quic-conn` separate 60-second budgets for each of two seeds. Each campaign starts with only the built-in inputs and keeps new corpus entries in memory. The per-input deadline is two seconds.

| Target | Seed | Mutation executions | Reported coverage edges |
| --- | ---: | ---: | ---: |
| `tls-tcp` | 1 | 42,720 | 1,046 |
| `tls-tcp` | 2 | 36,016 | 1,050 |
| `quic-conn` | 1 | 16,816 | 1,748 |
| `quic-conn` | 2 | 18,432 | 1,736 |

All four campaigns complete without a sanitizer report, crash, or input timeout. The 113,984 mutation executions exclude the built-in seed checks. Reported coverage grows through the final interval of every campaign, so the clean result does not imply that either target is exhausted. These campaigns drive the protocol state machines in process, not the live server's network I/O or runtime arena lifetimes.

To reproduce the budgets, run the commands below. Counts vary with machine load because the runs are time-limited.

```sh
timeout -k 5 120 bash scripts/macos-smoke.sh fuzz-asan
for target in tls-tcp quic-conn; do
    for seed in 1 2; do
        printf 'mode run\nseed %s\nseconds 60\nexecs 0\ntimeout 2\ntarget %s\ninputs\n' "$seed" "$target" |
            timeout -k 3 80 .build/macos-arm64/fuzz-asan
    done
done
```
