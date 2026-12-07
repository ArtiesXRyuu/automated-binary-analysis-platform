# Development roadmap

This table records the fifteen source-development work packages delivered for the private release candidate. Their historical reports are in [docs/development](docs/development/); they retain original implementation and test provenance, including AI-assisted development and the environments used for validation. Current operating instructions are in the [technical handover](docs/technical-handover.md).

| Part | Work package | Branch |
| --- | --- | --- |
| 01 | Foundation, threat model, and contracts | `design/foundation` |
| 02 | VM, toolchain, and fixture builds | `feature/toolchain-fixtures` |
| 03 | Safe ingestion and C++ reader | `feature/safe-ingest` |
| 04 | PE metadata adapter | `feature/pe-metadata` |
| 05 | ELF metadata adapter | `feature/elf-metadata` |
| 06 | Dependencies, strings, and entropy | `feature/static-features` |
| 07 | Capstone disassembly | `feature/disassembly` |
| 08 | Ghidra headless and function analysis | `feature/ghidra` |
| 09 | Control flow graph | `feature/cfg` |
| 10 | Call graph and cross-references | `feature/call-graph` |
| 11 | Feature exports and inputs for similarity analysis | `feature/features` |
| 12 | Job lifecycle and SQLite | `feature/job-store` |
| 13 | CLI, HTML, API, and dashboard | `feature/reporting` |
| 14 | Quality, benchmarks, and CI | `feature/quality` |
| 15 | Security gate, release, and demo | `release/v1.0.0-rc.1` |

Each work package had a separate acceptance boundary. Commands, observed results and outstanding checks are recorded in the [acceptance matrix](docs/acceptance.md).

The v1.0.0-rc.1 branch delivers the final private source candidate. The [acceptance matrix](docs/acceptance.md) tracks the distinct runtime and approval gates for stable release.
