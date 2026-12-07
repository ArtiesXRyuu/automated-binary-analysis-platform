# Technical handover

This repository implements a static analysis evidence pipeline for authorized educational ELF64 and PE64 inputs. The [roadmap](../ROADMAP.md) records the fifteen parts. The original engineering work includes architecture and tool locks, approved fixtures, secure snapshot ingestion, a C++ checked reader, validating PE/ELF adapters, bounded disassembly and headless exports, graph checking, function features, a fenced SQLite job store, read-only CLI/API and offline views, and reproducible benchmark, CI and candidate packaging controls.

LIEF parses metadata, Capstone decodes instructions and Ghidra supplies static analysis and function discovery. The project implements orchestration, validation, provenance, publication and measurement around those engines. The native reader validates byte ranges and arithmetic. It is separate from third-party disassembly. The storage contract verifies source identity and checksums before consumers see committed evidence.

## Owner closeout

The owner selected MIT for project-owned source and documentation and approved the private v1.0.0-rc.1 handover. Active development concluded at that scope. Acceptance A75 records this approval. Stable-release authorization remains a separate decision.

Future maintainers or users can resume the deferred isolated Ubuntu, Windows secure-access implementation, genuine MSVC-generated PE, and runtime validation work from the runtime register. Preserve the benchmark and regression records at their original commits. [Project license](../LICENSE) · [Third-party notices](../THIRD_PARTY_NOTICES.md)

## Operation and review

Use the [clean installation](runbooks/clean-installation.md), [demo](runbooks/demo.md), [API contract](contracts/local-api-v1.md) and [job-store runbook](runbooks/job-store.md). Record details of the environment and exact commit with every result. The [benchmark method](runbooks/benchmark.md) describes independent binary-level references, cold and warm ordering and sampled RSS. The benchmark describes five related source families. Compare compiler configurations at fixed evidence boundaries.

The [acceptance matrix](acceptance.md), [final verification record](development/part-15.md), [known limitations](../known-limitations.md) and [runtime register](deferred-runtime-validation.md) govern the handover. Stable release needs the genuine runtime evidence and approval described there. Disk and process limits are local controls. The supported service trust boundary is an operator-owned workspace and IPv4 loopback.

## Project summary for technical review

The platform combines LIEF, Capstone and Ghidra for static analysis of approved ELF64 and PE64 educational inputs. Its project-specific components include checked byte reads, secure artifact intake, validated function and graph contracts, supervised jobs and immutable evidence publication. The recorded ELF benchmarks support the measured Linux scope; the deferred runtime register distinguishes unverified PE and Windows checks. In a portfolio or interview, distinguish personal design, implementation and verification contributions from AI-assisted work and third-party engine functionality.
