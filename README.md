# automated-binary-analysis-platform
Automated static binary analysis and reverse engineering platform for PE and ELF executables using C++17, Python, Ghidra, LIEF, and Capstone, with control flow graphs and evidence-based reporting.

The goal is to report the structure, dependencies, inferred functions, and control flow of approved educational binaries in traceable JSON evidence. Target binaries are never executed.

## Use cases

- Compare the effects of compiler and optimization options on educational programs you build.
- Inspect sections, segments, and dependencies of explicitly authorized educational files.
- Compare function, control-flow, and call-graph findings with engine provenance and uncertainty.

## Planned support

| Platform | Format | Architecture | Byte order | Static address spaces |
| --- | --- | --- | --- | --- |
| Windows | PE32+ (`PE64`) | x86-64 | Little-endian | File offset, PE RVA |
| Linux | ELF64 | x86-64 | Little-endian | File offset, ELF link-time VA |

The first release excludes PE32/x86, ELF32, big-endian files, ARM/MIPS, Mach-O, .NET IL, and packed or obfuscated files. Function boundaries, indirect targets, and graph coverage may remain uncertain in static analysis. Windows reparse-point handling requires later validation. The ELF adapter supports sectionless inputs that satisfy the checked layout and rejects extended numbering.

## Architecture and trust boundary

Python will coordinate intake of approved fixtures. A checked C++17 reader will validate sizes, offsets, and spans. SHA-256 will identify a read-only snapshot for each job. In the isolated analysis VM, LIEF will read structural metadata, Capstone will decode validated spans, and Ghidra headless will export functions, blocks, and cross-references. NetworkX will validate CFG and call-graph integrity. The platform will publish versioned JSON evidence atomically and index jobs and results in SQLite. The CLI and local read-only FastAPI service expose approved results and offline-style HTML reports.

The VM design disables analysis networking and host shares. Workers receive only the input snapshot, required tools, and a job-specific work directory. Parser output is treated as untrusted data and validated before publication. See the [architecture](docs/architecture.md) and [threat model](docs/threat-model.md).

## Non-goals

Live malware, exploit development, binary patching, DRM or license bypass, credential extraction, memory collection, kernel drivers, firmware analysis, dynamic analysis, and downloading sample binaries from the Internet are out of scope. Binary Diffing and Memory Forensics are separate projects.

## Status

**Private source candidate v1.0.0-rc.1 · Part 15/15.** The Linux foundation includes verified snapshots, a C++17 checked reader, bounded PE32+ and ELF64 metadata, and static linkage, permissions, entropy and fixed marker evidence. Three approved ELF fixtures passed independent reference comparisons. The PE feature path was tested with synthetic structures. Real PE fixture evidence, Windows secure-open and the isolated Ubuntu VM remain pending. Verified ELF code ranges have bounded Capstone disassembly and Ghidra headless functions, control flow, call sites and selected references. Versioned function features carry checked static data for future Diffing and Forensics consumers. The internal Linux job store tracks attempts in SQLite, supervises static workloads and publishes validated JSON bundles for committed results. The installed CLI exposes approved analysis and verified JSON and offline HTML exports. A read-only FastAPI service exposes committed result metadata and reports on loopback. See the [reporting runbook](docs/runbooks/reporting.md).

Use CPython 3.12 and the [toolchain setup](docs/runbooks/toolchain-setup.md) for the locked development environment. See the [VM setup](docs/runbooks/vm-setup.md) and [fixture builds](docs/runbooks/fixture-builds.md) for operator procedures. See [approved fixture ingestion](docs/runbooks/safe-ingestion.md), [PE metadata](docs/runbooks/pe-metadata.md), [ELF metadata](docs/runbooks/elf-metadata.md), [static features](docs/runbooks/static-features.md), [bounded disassembly](docs/runbooks/disassembly.md), [Ghidra headless analysis](docs/runbooks/ghidra.md), [control-flow graphs](docs/runbooks/cfg.md), [call graphs and references](docs/runbooks/call-graph.md) and [function feature exports](docs/runbooks/function-features.md) for the internal workflow. See the [job-store runbook](docs/runbooks/job-store.md) for submission, result retrieval, and recovery. The configuration module still uses only the standard library and supports Python 3.11.

```sh
python3 -m unittest discover -s tests/contracts -v
```

[Configuration and evidence contracts](docs/requirements.md) · [Roadmap](ROADMAP.md) · [Acceptance matrix](docs/acceptance.md)

[Benchmark protocol](docs/runbooks/benchmark.md) · [Quality gates and hosted CI](docs/runbooks/quality-ci.md)

[Technical handover](docs/technical-handover.md) · [Clean installation](docs/runbooks/clean-installation.md) · [Private candidate packaging](docs/runbooks/release.md) · [Demo](docs/runbooks/demo.md) · [Known limitations](known-limitations.md)

## License

Project-owned source and documentation are licensed under MIT (SPDX: `MIT`). [License](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)

The owner concluded active development at the private `v1.0.0-rc.1` source-candidate scope. Runtime validation remains deferred. [Technical handover](docs/technical-handover.md)
