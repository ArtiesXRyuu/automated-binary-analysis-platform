# Part 02 · Toolchain and educational fixtures

Technical reference: the v0.1 technical booklet, December 2, 2026, pages 6, 7, 10, 11 and Appendix B.

## Repository preflight

GitHub reported the repository private and the default branch `main`. PR #1 was merged into `main` at `7d8b602f660ede48a40f5c1e6a1d1bec9892a0d3`. `git fetch origin` refreshed the references. The initial `design/foundation` working tree was clean. Its tip `0eea69623920ba98b5971d15b0941b515b6b1b47` was an ancestor of the merged commit and its tree matched updated `origin/main`. All 18 Part 01 tests passed before creating `feature/toolchain-fixtures` from `origin/main`.

## Observed environment

| Area | Hosted Debian evidence (Codex environment) |
| --- | --- |
| OS and CPU | Debian 13 (trixie), x86-64, Linux 6.18.64. Three CPUs visible, cgroup quota equivalent to two CPUs. |
| Memory and disk | 9.7 GiB visible memory, 8 GiB cgroup ceiling. Initial workspace filesystem 7.9 GiB with 7.5 GiB available before tool provisioning. |
| Base toolchain | CPython 3.12.14, GCC/G++ 14.2.0 (Debian 14.2.0-19), Git 2.56.1, GNU binutils 2.44, file 5.46, SQLite 3.53.1. |
| Build tools | CMake, CTest, and Ninja were absent from PATH initially. Provisioned CMake/CTest 4.2.1 and the Ninja 1.13.0 wheel in a temporary user-space tool environment. Clang, MSVC, and a verified MinGW-w64 cross-compiler were unavailable. |
| Existing Python packages | FastAPI 0.141.1, Pydantic 2.13.4, Uvicorn 0.52.1, jsonschema 4.26.0, pip 26.2.2, setuptools 84.2.1, and wheel 0.48.0 were visible before provisioning. A separate pre-existing tool directory had LIEF 1.0.0 and Capstone 5.0.9. The verified lock used a new venv. |
| Java and Ghidra | Java 21.0.13 was initially on PATH, without javac or Ghidra headless on PATH. A separate pre-existing tool directory had unpacked Ghidra and Temurin. Verification used fresh, checksum-matched official archives. |
| Network | Managed restricted egress with package-manager destinations. Official PyPI and GitHub release downloads succeeded. Offline installation was independently tested with the index disabled. |
| Separate environments | The user's Ubuntu 24.04 VM and Windows x64 Visual Studio environment were unavailable. Recorded resource and package observations apply only to this environment. |

No kernel, OS, host, or VM settings were changed. All newly provisioned tools and wheels stayed outside Git. The VM runbook specifies Smoke 2 vCPU/4 GiB/25 GiB, Full 4 vCPU/8–12 GiB/60 GiB with one worker, and Extended 6 vCPU/12–16 GiB/100 GiB. Full is the recommended local profile. [VM runbook](../runbooks/vm-setup.md)

## Dependencies and native build

`uv lock --check` verified the stable Linux x86-64/CPython 3.12 resolution. The lock contains 37 entries including the project. Exported SHA-256 pins with `uv export --locked --all-extras --all-groups --no-emit-project`; fetched 36 wheels with `pip download --require-hashes --only-binary=:all:`. Installed them into a fresh venv using `uv pip install --offline --no-index --require-hashes`. The offline synchronization check and `uv pip check` both passed. An offline installation of the project's src-layout package also succeeded with the pinned build backend, and the installed configuration module loaded the default configuration.

Both official release hashes matched local measurements. The Ghidra 12.2 release notes and asset metadata report SHA-256 `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67`. The Temurin 25.0.5.1+2 Linux x64 archive matched `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0` in both release asset metadata and Adoptium's published checksum file. Ghidra's official GettingStarted and application properties require a 64-bit JDK 25. The selected `java` and `javac` reported 25.0.5.1. `support/analyzeHeadless` with zero arguments printed `Headless Analyzer Usage` and returned 1. This was a launch check without a project or target. [Tool lock](../../tools.lock.json)

`cmake -S . -B workspace/native-part02 -G Ninja -DCMAKE_BUILD_TYPE=Release`, `cmake --build workspace/native-part02 --verbose`, and `ctest --test-dir workspace/native-part02 -C Release --output-on-failure` passed. GCC compiled with `-std=c++17`. CTest ran one compile-only check.

## Fixture evidence

The approved `fixtures/src/score.c` SHA-256 is `2ba63734b670a6beacb970532c6c4e6ecd71f71fae9733360e5b69cf43b70eac`.

| Artifact | SHA-256 | Size |
| --- | --- | ---: |
| `score-O0` | `f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63` | 17200 bytes |
| `score-O2` | `70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf` | 17552 bytes |
| `score-stripped` | `227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936` | 14384 bytes |

`python3 scripts/fixture.py build-elf` completed all GCC and binutils commands with exit 0. It used `cc -v -O0 -g`, `cc -v -O2 -g`, and `strip --strip-debug --strip-unneeded` on an O0 copy. The ignored build record stores exact commands, including compiler driver linker traces and read-only ELF headers, segments, sections, and symbols. `readelf` confirmed all three were little-endian ELF64 x86-64. `nm` observed all three named function symbols in O0 and O2. The stripped ordinary symbol table had no symbols. The [ground-truth notes](../../fixtures/expected/README.md) distinguish observations from source expectations. Cross-environment binary reproducibility was outside the observed result.

`python3 scripts/fixture.py manifest` and `python3 scripts/fixture.py verify` passed for three entries. Both measured the actual artifacts and checked format through readelf. The records use the unchanged Part 01 manifest schema. `python3 scripts/fixture.py build-pe` returned 2 because the x64 Visual Studio Developer environment was unavailable. There is no PE hash or compiler log to report. The Windows build procedure preserves the booklet's flag variants and adds explicit x64 linker selection, isolated debug output, and checked provenance.

## Final hardening

The final ELF rebuild compiled a private copy of the hash-approved source. This changed the debug source paths and measured digests from the previous run. All 15 recorded commands completed with exit 0. The build publishes only a complete output directory. Record version 2 distinguishes builds using the private-source workflow from earlier records, which remain local historical evidence. Contract tests verify that an older record cannot generate a current manifest and a failed build leaves no published output.

The 36-wheel offline installation was repeated in a fresh virtual environment from the verified wheelhouse. Lock synchronization and dependency checks passed. Ghidra and JDK archive digests were measured again and matched the existing verified records. The transitive license inventory was reconciled with wheel metadata and included notices. Library and tool versions were preserved.

## Contracts, security, and gate

- The locked venv ran 35 distinct Python contract tests, including the original 18, with zero failures or skips. Python with site packages disabled passed all 11 configuration tests. Repository-wide `ruff check .` passed after correcting I001 import ordering in `test_config.py` and `test_schemas.py`. Their assertions are unchanged. No repository type-check configuration is present.
- The build accepts only the fixed source and variants. It checks source identity, local output paths, artifact format, size, and digest. Cleanup rejects symbolic links and reparse points, unexpected entries, and changed outputs. Expected build filenames and official tool archive and wheel patterns are ignored.
- No generated target fixture was executed. Tool verification used package metadata, version probes, a target-free launcher, compile-only CTest, and read-only fixture reference utilities.
- The lock records optional or observed-only tools separately from verified distributions. Windows Python dependencies and the user's VM toolchain remain unverified. No Part 03 reader, ingestion, parser, or engine adapter is included.

**Recommendation: CONDITIONAL.** Source implementation is available for review. A07, A08, and A10 passed within the documented hosted Debian scope. A06 and A09 are blocked by unavailable target environments. A11–A75 remain `NOT RUN`. To complete Part 02 runtime acceptance, verify the isolated Full profile and tested toolchain in the user's Ubuntu VM, then perform the actual Windows x64 build and verify its manifest and provenance. Conditional Part 03 source progression requires user approval and an approved, integrity-checked fixture manifest. Runtime gates remain in the [deferred validation register](../deferred-runtime-validation.md). [Acceptance matrix](../acceptance.md)
