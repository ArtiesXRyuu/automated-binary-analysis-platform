# Acceptance matrix

Criteria are translated from the technical booklet v0.1, Appendix B, pages 39–41. Part 01 evaluates A01–A05. Statuses are `PASS`, `FAIL`, `BLOCKED`, and `NOT RUN`.

| ID | Appendix B criterion | Status |
| --- | --- | --- |
| A01 | Review the README scope and non-goals | PASS |
| A02 | Review consistency between the ADRs and threat model | PASS |
| A03 | Review all 15 parts and their branch mappings | PASS |
| A04 | Test configuration limits and unknown-key rejection | PASS |
| A05 | Verify private repository visibility, ignore rules, and secret policy | PASS |
| A06 | Check VM isolation and resource allocation | NOT RUN |
| A07 | Record the toolchain lock, checksums, and licenses | NOT RUN |
| A08 | Record ELF O0/O2 build digests and compiler logs | NOT RUN |
| A09 | Build and hash PE x64 or mark the check BLOCKED | NOT RUN |
| A10 | Verify the fixture manifest and ground truth | NOT RUN |
| A11 | Reject IDs absent from the manifest | NOT RUN |
| A12 | Test symlinks, reparse points, and path traversal | NOT RUN |
| A13 | Prevent snapshot publication on a hash or size mismatch | NOT RUN |
| A14 | Test C++ boundaries, overflow, and zero-length input | NOT RUN |
| A15 | Verify input immutability, size limits, and cleanup | NOT RUN |
| A16 | Extract metadata from a real PE x64 fixture | NOT RUN |
| A17 | Match PE entry RVA and section offsets against a reference | NOT RUN |
| A18 | Return a safe error for a truncated PE header | NOT RUN |
| A19 | Reject unsupported PE machine types and magic values | NOT RUN |
| A20 | Test PE file-backed mappings and ambiguous spans | NOT RUN |
| A21 | Extract metadata from an ELF64 x86-64 fixture | NOT RUN |
| A22 | Compare ELF headers and segments with readelf | NOT RUN |
| A23 | Reject incorrect ELF class, endianness, and architecture | NOT RUN |
| A24 | Test PT_LOAD mapping, BSS, and NOBITS | NOT RUN |
| A25 | State support for sectionless ELF and extended numbering | NOT RUN |
| A26 | Normalize dependencies, imports, and exports | NOT RUN |
| A27 | Test entropy values of 0, 8, and null | NOT RUN |
| A28 | Verify synthetic marker counts | NOT RUN |
| A29 | Display non-UTF-8 and control characters safely | NOT RUN |
| A30 | Verify feature provenance and partial-result semantics | NOT RUN |
| A31 | Test Capstone with a synthetic mov/ret fixture | NOT RUN |
| A32 | Enforce decode ranges and instruction limits | NOT RUN |
| A33 | Return partial results for truncated instructions | NOT RUN |
| A34 | Verify executable spans are file-backed | NOT RUN |
| A35 | Compare selected addresses between Ghidra and Capstone | NOT RUN |
| A36 | Verify Ghidra/JDK compatibility and run a headless smoke test | NOT RUN |
| A37 | Compile the export script and verify controlled termination | NOT RUN |
| A38 | Compare entry points of known O0 functions | NOT RUN |
| A39 | Label uncertainty for O2 and stripped binaries | NOT RUN |
| A40 | Prevent publication on timeout or incomplete export | NOT RUN |
| A41 | Verify CFG node IDs and edge reference integrity | NOT RUN |
| A42 | Verify the graph for a known branch fixture | NOT RUN |
| A43 | Handle loops and self-loops correctly | NOT RUN |
| A44 | Handle indirect or unknown targets and partial graphs | NOT RUN |
| A45 | Enforce graph size limits and render safely | NOT RUN |
| A46 | Verify direct call sites | NOT RUN |
| A47 | Represent recursion as a self-edge | NOT RUN |
| A48 | Represent unresolved calls with a null target | NOT RUN |
| A49 | Keep data cross-references out of the call graph | NOT RUN |
| A50 | Test duplicate call sites and IDs | NOT RUN |
| A51 | Verify feature histograms and instruction counts | NOT RUN |
| A52 | Verify feature schema version and deterministic ordering | NOT RUN |
| A53 | Distinguish null and partial feature results | NOT RUN |
| A54 | Verify deterministic binary-local IDs and address types | NOT RUN |
| A55 | Test the consumer contract for Diffing and Forensics | NOT RUN |
| A56 | Verify atomic job claims with two competing workers | NOT RUN |
| A57 | Terminate the process tree on timeout | NOT RUN |
| A58 | Run negative tests for output, log, and disk limits | NOT RUN |
| A59 | Verify SQLite foreign keys and publication | NOT RUN |
| A60 | Reconcile crashes and orphaned output and give retries new IDs | NOT RUN |
| A61 | Verify the CLI exit-code contract | NOT RUN |
| A62 | Test API health, UUIDs, 404 responses, and partial results | NOT RUN |
| A63 | Verify HTML escaping and offline static assets | NOT RUN |
| A64 | Bind to loopback and reject arbitrary paths | NOT RUN |
| A65 | Verify JSON and HTML export hashes and schema | NOT RUN |
| A66 | Record unit, contract, native, and adapter test evidence | NOT RUN |
| A67 | Check the target of 25 builds and identify blocked builds | NOT RUN |
| A68 | Define ground truth for precision and recall | NOT RUN |
| A69 | Measure wall time, RSS, and timeouts | NOT RUN |
| A70 | Pin CI SHAs, verify the lock, and scan secrets and licenses | NOT RUN |
| A71 | Verify a clean clone and reinstall | NOT RUN |
| A72 | Check isolated VM egress and host mounts | NOT RUN |
| A73 | Generate PE and ELF reports end to end | NOT RUN |
| A74 | Verify the release manifest, SBOM, and SHA256SUMS | NOT RUN |
| A75 | Review the demo, documentation, known limitations, and approval | NOT RUN |

## Part 01 final verification

| ID | Verification | Observed evidence |
| --- | --- | --- |
| A01 | Reviewed README against the booklet's scope and non-goals. | The README defines approved educational use, PE32+/ELF64 x86-64 support, exclusions, and the status of runtime acceptance. |
| A02 | Reviewed the architecture, eight ADRs, and threat model against the booklet. | The decisions cover the designated engines, reader boundary, VM, evidence publication, JSON contract, and SQLite. The six documented risks have corresponding controls and verification boundaries. |
| A03 | Extracted the booklet with `pdftotext -layout` and compared the numbered branch mappings and Appendix B criteria. | All 15 branch mappings matched. All 75 original criterion IDs and definitions reconciled before English translation. A06–A75 remain `NOT RUN`. |
| A04 | Ran `python3 -m unittest discover -s tests/contracts -v` and `python3 -S -m unittest discover -s tests/contracts -p test_config.py`. | 18 tests passed, including 11 configuration tests and seven tests covering both Draft 2020-12 schemas. The 11 configuration tests also passed with site packages disabled. Tests covered defaults, unknown and missing keys, invalid types, negative budgets, zero timeouts and workers, networking, and effective configuration hashing. |
| A05 | Checked GitHub repository metadata, `git ls-remote --symref origin HEAD`, `git check-ignore --stdin`, and the policy in `AGENTS.md`. | GitHub reported `private` and `main`. All 19 excluded paths and six visible paths matched expectations. The repository policy prohibits committing secrets and personal information. |

The first verification recorded A05 as `FAIL` while GitHub reported public visibility. The user changed the visibility to private. The repeat and final checks both verified the private setting.

See the [Part 01 development record](development/part-01.md) for commands and delivery scope. Runtime acceptance remains pending.
