# Requirements and data contracts

Design v0.1 follows pages 4–9 and Appendices A and B of the technical booklet. This document records product requirements and the contracts verifiable in Part 01.

## Functional scope

| ID | Requirement | First-release boundary |
| --- | --- | --- |
| FR01 | Input intake and SHA-256 | Local approved fixture manifest and job-specific snapshot |
| FR02 | PE32+ and ELF64 metadata | x86-64, little-endian |
| FR03 | Sections, segments, imports, and exports | Read-only access with explicit unknown fields |
| FR04 | Disassembly | Validated executable, file-backed spans |
| FR05 | Functions and CFGs | Ghidra inference with provenance and coverage |
| FR06 | Call graphs and cross-references | Explicit unresolved targets |
| FR07 | Reporting and comparison inputs | JSON, HTML, graphs, and a SQLite index |
| FR08 | Local API and dashboard | Loopback, read-only, published results |

Jobs have time, size, and resource limits. The system never launches the target as a process. Treat inputs, engine outputs, and displayed report text as untrusted. Record the binary digest, effective configuration digest, engine versions, and analysis limitations for reproducibility.

## Configuration

[`configs/default.toml`](../configs/default.toml) supplies all defaults. The root, `limits`, and `analysis` tables reject unknown keys and require every declared key. Limits must be TOML integers. `job_seconds` and `workers` must be at least 1, and other limits may be zero. A zero budget permits no allocation of that resource. If a limit interrupts an analysis stage, record the affected coverage. Allowlists must be nonempty lists of unique supported values. `analysis.network` must be the boolean `false`.

The future CLI will validate resolved defaults and allowed overrides on every invocation and record `config_sha256`. If validation rejects the invocation before an effective config exists, record the validation error. Evidence from a job carries the same digest. Hash UTF-8 JSON bytes with keys sorted lexically at every level, no spaces around separators, and no trailing newline. Preserve array order. TOML comments, whitespace, and key order do not affect the digest. VM and system-call network policies will enforce isolation independently of configuration.

## Analysis evidence

[`analysis-v1.json`](../schemas/analysis-v1.json) uses JSON Schema Draft 2020-12. The Appendix A core requires `schema_version`, `run_id`, `binary_id`, `status`, `input`, `engines`, and `limitations`. The other declared fields are optional in the draft. A future producer records `config_sha256` for every analysis started with valid configuration. Core objects reject undeclared properties. Namespaced additions belong under `extensions` and cannot change the meaning of core fields.

| Field | Meaning |
| --- | --- |
| `schema_version` | Draft contract version `1.0.0` |
| `run_id` | Random, lowercase, hyphenated UUIDv4 for each job attempt |
| `binary_id` | SHA-256 digest of snapshot bytes with the `sha256:` prefix |
| `config_sha256` | Unprefixed SHA-256 digest of the resolved and validated configuration |
| `status` | Result state: `SUCCESS`, `PARTIAL`, `FAILED`, `TIMEOUT`, or `REJECTED` |
| `input` | Approved `fixture_id` and measured `size_bytes`, or a `null` size when unavailable |
| `engines` | Names and versions of tools invoked |
| `format`, `architecture` | Identified binary format and instruction set |
| `address_spaces` | Address spaces used by the evidence |
| `sections`, `segments` | Structural records with file and virtual spans |
| `dependencies` | Library, import, and export observations |
| `functions`, `cfgs` | Function entries, body spans, blocks, and edges |
| `calls`, `xrefs` | Call sites and cross-references between addresses |
| `features` | Derived features at binary or function scope |
| `limitations` | Missing or interrupted observations described by code, stage, and optional scope |
| `metrics` | Wall-clock milliseconds and peak RSS bytes |

Unprefixed SHA-256 digests use 64 lowercase hexadecimal characters. Addresses carry a `file_offset`, `pe_rva`, or `elf_link_va` space tag and a lowercase `0x` value of at most 64 bits. Zero is `0x0`. Other values omit leading zeroes. Spans include the start and exclude the end. Translate between PE RVA, ELF link-time VA, and file offsets only across verified mappings. Runtime virtual addresses are outside this static contract.

Each finding carries its source engine and stage in `provenance`. Confidence is `observed` for direct observations, `inferred` for engine deductions, or `unknown` when confidence cannot be assessed. CFG blocks and edges inherit graph provenance. An empty array means the stage examined its scope and found no records. A `null` value is unknown. An absent field was omitted by the producer. `PARTIAL` marks limited coverage and `limitations` describes the affected scope. A successful run can still contain inferred findings. Rejections before a digest is available are recorded in the job log.

### Cross-field validation

- Resolve the fixture ID to an approved manifest entry. Check snapshot size and SHA-256 against the evidence and manifest. Compare the configuration digest to the effective configuration for the same invocation.
- Require unique engine names and record IDs within their scopes. Keep function and other binary-local IDs deterministic for the same input. Link each CFG to one function and allow at most one CFG per function. Resolve call, CFG, and feature references to published records. Resolve block IDs within their CFG and reject duplicate call-site records.
- Check format and declared address-space compatibility. Validate file spans within the snapshot and virtual spans within valid, overflow-safe mappings. Decode only spans backed by file bytes.
- Enforce collection sizes, graph budgets, runtime, logs, and output limits with effective configuration and worker policy. Resolve source engines to unique `engines` entries.
- Publish `SUCCESS` only after required stages complete. Record a reason for `PARTIAL`, `FAILED`, `TIMEOUT`, or `REJECTED`. Match partial graphs or functions to run coverage and limitations. An `UNKNOWN` feature has a `null` value. Preserve `null` for unresolved edges and targets.
- Record the `result.json` digest in the package manifest. Record the package manifest's digest separately in the release record. The fixture manifest records input and source digests.

## Educational fixture manifest

[`manifest.schema.json`](../fixtures/manifest.schema.json) covers original or explicitly approved educational files. Each entry records the fixture ID, relative artifact path, size and SHA-256, format, ISA, platform, authorization reference, source path and digest, compiler version, and build options. Keep sensitive personal information out of authorization references. Expected source functions alone cannot establish binary ground truth after optimization or inlining.

Cross-field validation will check ID uniqueness, format and platform compatibility, file size and hash, authorization scope, and path containment under separate trusted roots. Reject traversal, symlinks, reparse points, and Windows device names during path resolution. Schema-valid path syntax alone grants no file access.
