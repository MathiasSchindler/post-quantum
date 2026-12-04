# Native linker sources

This directory contains the CC0 source subsets required to bootstrap the lab's
macOS arm64 linker. No external repository checkout, GitHub authentication, or
download is needed. Generated tools and objects live in `.build/macos-arm64/linker/`
at the project root.

## Provenance

| Directory | Upstream | Revision |
| --- | --- | --- |
| [greenfield/](./greenfield/) | `MathiasSchindler/greenfield` | `e548848b6106c45a24fc2f78499490ba98dac31f` |
| [newos/](./newos/) | `MathiasSchindler/newos` | `710b48414a0a31c305060284ab720cd362eca30f` |

Both subsets retain their upstream CC0 licenses. C, assembly, headers, and the
embedded NewOS PE stub are copied without modification, with their original
relative paths. Greenfield's `src/linker/lto.sh` and `src/tools/audit_macos.sh`
are included as [greenfield/lto.sh](./greenfield/lto.sh) and
[greenfield/audit_macos.sh](./greenfield/audit_macos.sh).

Only the linker translation units and their source/header dependencies are
included, not the upstream projects' applications or build caches. NewOS's
multi-format linker retains its ELF and PE code because its command-line and
linker implementation reference those backends.

## Bootstrap

The local [Makefile](./Makefile) preserves the upstream bootstrap stages:

1. Clang and the host system linker build the hosted NewOS bootstrap tool.
2. NewOS links an unprotected Greenfield seed from freestanding objects.
3. That seed links a stack-protected Greenfield stage 1.
4. Stage 1 links the final stack-protected Greenfield linker.

The final linker creates the lab's normal and instrumented executables. They
remain freestanding, with no explicit dylib dependencies. The hosted NewOS tool
is only a build-time dependency. Greenfield's LTO driver uses the installed LLVM
tools, and its audit helper verifies executable layout and code signatures.

The normal native build invokes these rules automatically. To rebuild only the
linker from the project root:

```sh
make -C src/linker CC=/opt/homebrew/opt/llvm/bin/clang
```
