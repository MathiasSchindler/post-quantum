# Native linker sources

This directory contains the CC0 Greenfield source subset required to bootstrap the lab's
macOS arm64 linker. No external repository checkout, GitHub authentication, or
download is needed. Generated tools and objects live in `.build/macos-arm64/linker/`
at the project root.

## Provenance

| Directory | Upstream | Revision |
| --- | --- | --- |
| [greenfield/](./greenfield/) | `MathiasSchindler/greenfield` | `e548848b6106c45a24fc2f78499490ba98dac31f` |

The subset retains its upstream CC0 license. C, assembly, and headers are copied
without modification, with their original relative paths. Greenfield's
`src/linker/lto.sh` and `src/tools/audit_macos.sh` are included as [greenfield/lto.sh](./greenfield/lto.sh) and
[greenfield/audit_macos.sh](./greenfield/audit_macos.sh).

Only the linker translation units and their source/header dependencies are
included, not the upstream project's applications, compiler, or build caches.

## Bootstrap

The local [Makefile](./Makefile) builds Greenfield in three stages:

1. Clang and the host system linker link an unprotected Greenfield seed from
   freestanding objects. dyld starts it through `LC_MAIN`, whose `argc`/`argv`
   registers match Greenfield's `__start`.
2. That seed links a stack-protected Greenfield stage 1.
3. Stage 1 links the final stack-protected Greenfield linker.

The final linker creates the lab's normal and instrumented executables. They
remain freestanding, with no explicit dylib dependencies. The host-linked seed
is only a build-time intermediate. Greenfield's LTO driver uses the installed LLVM
tools, and its audit helper verifies executable layout and code signatures.

The normal native build invokes these rules automatically. To rebuild only the
linker from the project root:

```sh
make -C src/linker CC=/opt/homebrew/opt/llvm/bin/clang
```
