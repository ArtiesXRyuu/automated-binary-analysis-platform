# Architecture

Design v0.1 defines the planned components and trust boundaries for approved educational PE32+ and ELF64 x86-64 files. Part 01 delivers the configuration validator and its tests, the data contracts, and the design.

```mermaid
flowchart TD
    Manifest["Approved fixture manifest"] --> Ingest["Intake, checked reader, SHA-256 snapshot"]
    Ingest --> Worker
    subgraph VM["Isolated analysis VM"]
        Worker["Job-specific worker"] --> LIEF["LIEF PE/ELF metadata"]
        Worker --> Capstone["Capstone bounded decode"]
        Worker --> Ghidra["Ghidra headless export"]
    end
    LIEF --> Normalize["Python normalization and schema validation"]
    Capstone --> Normalize
    Ghidra --> Normalize
    Normalize --> Graphs["CFG, call graph, cross-references, and NetworkX validation"]
    Graphs --> Publish["Atomic publication of validated JSON and manifest"]
    Publish --> Index["SQLite job and result index"]
    Publish --> Report["Approved HTML report and dashboard"]
    Index --> Read["CLI and loopback read-only FastAPI"]
    Report --> Read
```

| Component | Responsibility | Decision |
| --- | --- | --- |
| C++17 checked reader | Overflow-safe byte spans and bounded reads | [ADR 004](adr/004-native-reader-and-orchestration.md) |
| Python orchestration | Job lifecycle, adapter coordination, validation, and reporting | [ADR 004](adr/004-native-reader-and-orchestration.md) |
| LIEF | PE/ELF structural metadata | [ADR 001](adr/001-lief-metadata.md) |
| Capstone | Bounded decoding of validated executable, file-backed spans | [ADR 002](adr/002-bounded-capstone.md) |
| Ghidra headless | Function, block, and cross-reference inference and versioned export | [ADR 003](adr/003-ghidra-headless.md) |
| NetworkX | Graph integrity and metrics, with unresolved edges preserved | [Data contracts](requirements.md) |
| Isolated VM | Primary worker trust boundary | [ADR 005](adr/005-vm-isolation.md) |
| JSON evidence package | Evidence identity, validation, and atomic publication | [ADR 006](adr/006-immutable-evidence.md), [ADR 007](adr/007-versioned-json.md) |
| SQLite | Job lifecycle and published evidence index | [ADR 008](adr/008-sqlite-index.md) |
| CLI, FastAPI, and HTML | Local job access and read-only presentation of approved results | [Threat model](threat-model.md) |

Publication requires schema and cross-field validation. A same-filesystem rename publishes the job-specific staging directory. SQLite indexes the package after publication is verified. Reconciliation checks the published manifest after interruption. The read-only API resolves published run IDs and accepts neither arbitrary paths nor analysis commands.

Planned source directories are `src/binarylab/` for Python adapters and services, `native/` for the checked reader, `ghidra_scripts/` for exports, `fixtures/` for educational sources and ground-truth references, and `tests/` for tests. Jobs, logs, and generated local files stay in the ignored `workspace/` directory.


## Part 03 implementation boundary

Python resolves the approved fixture ID, validates the trusted manifest and opens the source by Linux directory descriptors. It publishes a verified snapshot atomically under the run ID. Only the snapshot enters the future reader or worker boundary. Ingestion evidence records content identity and declared metadata. Native reads validate the verified file size, range and destination buffer in a separate C++17 library. Signature recognition does not establish PE/ELF validity or architecture. The versioned JSON/CLI process contract remains the integration boundary. [Ingestion and reader contract](runbooks/safe-ingestion.md)


## Part 04 implementation boundary

The PE adapter validates the trusted snapshot's header layout and file-backed spans before transfer by a read-only descriptor to a bounded LIEF subprocess. The worker hashes the exact descriptor stream before calling LIEF. The parent checks normalized observations against the preflight layout and revalidates the canonical snapshot and inode after the worker. Results are partial analysis evidence with PE-specific fields under `extensions.binarylab.pe`. The subprocess uses resource controls, while the offline VM remains the primary security boundary. [PE contract](runbooks/pe-metadata.md)


## Part 05 implementation boundary

The little-endian x86-64 ELF64 adapter shares the verified descriptor transport, approval check and canonical span representation with PE. An independent structural preflight checks header tables, file spans, section names and load geometry. The pinned read-only stream reaches LIEF only after preflight and is hashed again inside the bounded worker. The parent compares LIEF observations with the verified layout and checks the snapshot identity after worker exit. The ELF adapter corroborates PIE and shared-library classifications with structural evidence. Both formats use the same bounded transport and preserve format-specific errors. `PT_LOAD` provides link-time VA to file-offset translation only for uniquely file-backed spans. Virtual tails and NOBITS remain virtual. ELF and PE both produce schema-validated partial evidence and use separate metadata extensions. The ELF extension records the link-time entry, optional mapped file offset and explicit limitations. The VM remains the principal isolation boundary. [ELF contract](runbooks/elf-metadata.md)


## Part 06 implementation boundary

Static features retain the metadata adapter's structurally verified sections and segments. A separate bounded LIEF worker extracts static linkage after snapshot approval and preflight. It reports canonical escaped display values or unavailable names and preserves the source positions of dynamic symbols and PE import entries. The shared subprocess collector bounds the combined reference-tool stdout and stderr. The parent computes entropy over checked file spans with an aggregate sample budget and counts two fixed educational markers. The combined evidence preserves format-specific metadata and adds feature provenance, coverage and sample sizes under the existing schema. [Static feature contract](runbooks/static-features.md)


## Part 07 implementation boundary

Disassembly starts from approved snapshot evidence and a manifest-authorized symbol identity. An independent symbol size and checked executable file mapping establish an ELF range. The bounded x86-64 worker observes instructions without inferring function boundaries. The parent checks address continuity and compares each instruction encoding against the bounded bytes read from the same verified snapshot descriptor. The existing schema carries a dedicated disassembly extension with verified range identities, requested and decoded extents, counts and partial reasons. Synthetic PE exercises the mapping and decoder contract. Production PE selection awaits independent boundary evidence. [Bounded disassembly](runbooks/disassembly.md)


## Part 08 implementation boundary

Headless analysis consumes the same approved snapshot and verified Capstone ranges in a private project. The reviewed exporter finalizes bounded JSONL, and publication depends on process success, timeout status, snapshot integrity, a final job resource check and a valid completion record with bounded rows and known address spaces. Executable file mappings independently establish address normalization. Resolved Ghidra candidates enter the existing function schema. Raw observations, file mappings, external and unresolved entries, and cross-engine comparisons remain in the namespaced extension. [Ghidra headless contract](runbooks/ghidra.md)

### Static control-flow evidence

The CFG adapter opts into the version 2 headless export while standalone function export uses version 1. A single approved analysis provides functions, blocks and evidence sites. Validated mappings and function range lists establish block membership and file backing. Only supported block-to-block transfers within the same function enter NetworkX. The existing `cfgs` contract carries single-span blocks, while `binarylab.cfg` preserves full ranges, raw observations, classifications, metrics and limits. Synthetic exit normalization applies only to eligible complexity calculations. Known secondary entries, terminating calls and parallel transfers that collapse to one directed pair prevent a definite complexity result. The structured display is bounded to 200 observed blocks. [CFG runbook](runbooks/cfg.md)

### Call sites and selected references

Version 3 of the fixed Ghidra protocol adds listing and ReferenceManager observations to the same functions and CFG stream. The adapter verifies executable source bytes, function ownership, raw reference metadata and independently checked target mappings. Direct internal edges require matching instruction evidence and a verified candidate entry. Evidence validation requires complete call encodings and consistent, non-overlapping instruction records. Existing schema fields carry calls and xrefs. The `binarylab.call_graph` extension retains binary-scoped identities, raw references, resolution status, metrics and coverage. Individual observations and NetworkX endpoint pairs are counted separately. Selected and CFG instructions share one instruction budget, and reference records and CFG edges share one edge budget. [Call graph runbook](runbooks/call-graph.md)

### Versioned function features

A bounded deterministic projection consumes the verified Part 10 analysis and snapshot. It checks feature ownership, instruction bytes and ranges, CFG endpoints, call-site references and independent static mappings. Core analysis and Part 06 features keep their original schemas. A separate v1 document carries distinct observation status, binary-scoped function IDs, metrics and static module mappings. A canonical payload digest isolates reproducible values from run identity. The call scope is complete only when verified call instructions reconcile with the call-site evidence. Independent readers enforce executable mapping, coverage and identity invariants and expose only the known data needed by the future Diffing and Forensics projects. [Feature data contract](contracts/function-features-v1.md)

### Local job lifecycle and immutable result store

Part 12 binds the existing ingestion run UUID, snapshot identity and effective configuration to a SQLite job. The index selects the oldest queued job by UTC timestamp and UUID inside a write transaction. A claim token fences publication, and a supervisor lease protects active attempts from maintenance. The production worker limit is one.

The controller retains the claim while a fixed Linux guardian supervises the static analysis and feature-export processes against one deadline. The controller checks both documents and the snapshot, stages fixed-name artifacts, and conditions database publication on a valid claim and a deadline check before commit. The guardian verifies live ancestry before signaling and keeps a durable marker when reaping cannot be established. Consumers open the committed index entry first and verify the manifest and artifact hashes on every read. Reconciliation acquires an exclusive lease and quarantines uncommitted or invalid evidence without deleting it. See the [job-store runbook](runbooks/job-store.md).

### Part 13 reporting

The installed CLI claims only its own submitted run while using the Part 12 production worker limit. The ordinary queue path keeps its existing oldest-first ordering. Run listing uses parameter-bound, bounded pages and an allowlisted projection. The JSON exporter retains complete verified evidence. Jinja2 generates bounded offline HTML from checked documents and repository-owned styles. Both exports provide a digest over the actual output bytes.

FastAPI opens the index in SQLite read-only mode. The HTTP process is bound to IPv4 loopback, validates Host, and accepts only the enumerated read routes. Committed evidence passes the existing artifact and schema checks before HTML rendering or an API success. View failures leave the original evidence intact. [API contract](contracts/local-api-v1.md)

### Part 14 quality evidence

The benchmark harness compiles repository-owned educational sources in an isolated campaign workspace and verifies static references before submitting jobs. It uses the production job store and guardian. An optional inherited descriptor carries a sampled RSS observation to the controller and leaves the immutable analysis and feature contracts unchanged. Versioned benchmark and quality summaries record measured outputs and remaining gaps. Hosted CI executes the supported serial and native regression gates, independently of the separate local Ghidra campaign. [Benchmark protocol](runbooks/benchmark.md) · [CI runbook](runbooks/quality-ci.md)

### Part 15 candidate boundary

The source candidate is built from an exact clean Git inventory. Independent archive verification matches every regular member to committed bytes. The package also carries an offline CycloneDX inventory and allowlisted educational reports obtained from verified SQLite results. A versioned manifest and SHA256SUMS cover the package inventory. [Release runbook](runbooks/release.md)
