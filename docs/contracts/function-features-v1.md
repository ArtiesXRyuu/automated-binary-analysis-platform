# Function feature and consumer contract v1.0.0

The [JSON Schema](../../schemas/function-features-v1.json) uses Draft 2020-12. A report contains the contract version, a separate run ID, the static payload and its SHA-256 digest. The hashed payload includes the binary and analysis settings, function measurements and coverage, and static forensics evidence. The digest is computed over the payload encoded as compact JSON with sorted object keys, ASCII escaping and no non-finite numbers. Array order follows the documented identity or address order. Run IDs, job paths, timestamps and engine durations are outside the payload. Equal payload digests establish identical serialized feature data for that contract and analysis, with no semantic relation implied between different binaries.

Major versions change breaking contracts. Version 1 readers accept compatible minor and patch versions through the fixed payload and optional namespaced envelope extensions. Minor versions can add optional advisory fields in that envelope. The public consumers project only the known payload, and advisory envelope values are outside the payload digest. A different major, an unknown payload field, duplicate JSON keys, noncanonical addresses, invalid collection sizes or a digest mismatch fail validation. Readers independently verify canonical identities, the legacy core-to-binary-scoped binding, executable mapping coverage, measurement spans and count bounds after schema validation.

## Function measurements

The binary identity uses the SHA-256 of the approved disk snapshot. Function rows preserve the existing core function ID and previous binary-scoped Ghidra ID. The cross-project ID uses the binary identity and canonical normalized entry object, encoded in the existing SHA-256 identity construction. Function names are display metadata. Function order is by numeric normalized entry. Body ranges are sorted and retain discontiguous spans.

Each measurement has a status, provenance and explicit limitations.

| Measurement | Complete scope and value |
| --- | --- |
| Instructions | Validated selected Capstone instructions cover the whole verified function body. The coverage field lists the merged normalized byte spans. The histogram uses ASCII lowercase mnemonics. Frequencies sum to the number of distinct retained instruction addresses. A subset produces PARTIAL and its measured counts. Absent observations produce null count, null histogram and null coverage. |
| CFG | The checked Part 09 CFG covers the observed body and its supported flow. Nodes count verified blocks. Edges count unique resolved directed endpoint pairs, with self-edges included. Measurable incomplete graphs are PARTIAL. |
| Calls | The verified body has complete instruction and graph coverage and the listing and reference budgets completed. Observed call sites must reconcile with the call instructions in the complete Capstone coverage. Counts are distinct observed site addresses within each category. Direct, indirect and unknown classify the instruction. Unresolved is a separate target-resolution dimension and can overlap an instruction category. |
| Function | Every measurement must be COMPLETE for a complete function record. Some reliable evidence gives PARTIAL. All three unavailable measurements give UNKNOWN. |

An observed call collection can be empty in a verified complete scope. Its counts are zero. A single verified CFG node can have zero internal edges. No instruction histogram is emitted for an unavailable scope. Instruction ordering and overlap checks reject conflicting observations and suppress exact repeats across selected ranges. The histogram applies no operand, register or semantic normalization. The accepted Ghidra and Capstone comparison ledger provides a separate consistency check.

## Binary Diffing input

`read_diffing_input` projects the binary identity, format, architecture, ISA, effective analysis limits, configuration hash, engine versions and function features. A future comparison requires compatible schema semantics, ISA, engine versions and analysis settings, together with compatible coverage. For future datasets, split by source program family so optimization builds, stripped variants and related binaries cannot leak across evaluation partitions.

## Memory Forensics input

`read_forensics_input` projects the disk module identity, checked static sections and segments, file-backed mappings and optional GNU ELF build ID. ELF build IDs come from bounded GNU notes in independently preflighted segments. Unsupported, absent, conflicting or invalid observations leave the build ID null. Module mapping evidence records a static file interval and its link-time VA or RVA interval. A future consumer must supply separate runtime load evidence to establish a runtime VA. PE RVAs, ELF link-time VAs and file offsets retain distinct address-space tags. A disk SHA-256 identifies approved disk bytes, and a memory acquisition can produce different bytes after relocation or runtime modification.
