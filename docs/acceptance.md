# Acceptance matrix

Criteria are translated from the technical booklet v0.1, Appendix B, pages 39–41. Part 01 evaluates A01–A05. Part 02 evaluates A06–A10. Part 03 evaluates A11–A15. Part 04 evaluates A16–A20. Part 05 evaluates A21–A25. Part 06 evaluates A26–A30. Part 07 evaluates A31–A35. Part 08 evaluates A36–A40 and rechecks A35. Part 09 evaluates A41–A45. Part 10 evaluates A46–A50. Part 11 evaluates A51–A55. Part 12 evaluates A56–A60. Part 13 evaluates A61–A65. Part 14 evaluates A66–A70. Part 15 evaluates A71–A75. Statuses are `PASS`, `FAIL`, `BLOCKED`, and `NOT RUN`.

| ID | Appendix B criterion | Status |
| --- | --- | --- |
| A01 | Review the README scope and non-goals | PASS |
| A02 | Review consistency between the ADRs and threat model | PASS |
| A03 | Review all 15 parts and their branch mappings | PASS |
| A04 | Test configuration limits and unknown-key rejection | PASS |
| A05 | Verify private repository visibility, ignore rules, and secret policy | PASS |
| A06 | Check VM isolation and resource allocation | BLOCKED |
| A07 | Record the toolchain lock, checksums, and licenses | PASS |
| A08 | Record ELF O0/O2 build digests and compiler logs | PASS |
| A09 | Build and hash PE x64 or mark the check BLOCKED | BLOCKED |
| A10 | Verify the fixture manifest and ground truth | PASS |
| A11 | Reject IDs absent from the manifest | PASS |
| A12 | Test symlinks, reparse points, and path traversal | BLOCKED |
| A13 | Prevent snapshot publication on a hash or size mismatch | PASS |
| A14 | Test C++ boundaries, overflow, and zero-length input | PASS |
| A15 | Verify input immutability, size limits, and cleanup | PASS |
| A16 | Extract metadata from a real PE x64 fixture | BLOCKED |
| A17 | Match PE entry RVA and section offsets against a reference | BLOCKED |
| A18 | Return a safe error for a truncated PE header | PASS |
| A19 | Reject unsupported PE machine types and magic values | PASS |
| A20 | Test PE file-backed mappings and ambiguous spans | PASS |
| A21 | Extract metadata from an ELF64 x86-64 fixture | PASS |
| A22 | Compare ELF headers and segments with readelf | PASS |
| A23 | Reject incorrect ELF class, endianness, and architecture | PASS |
| A24 | Test PT_LOAD mapping, BSS, and NOBITS | PASS |
| A25 | State support for sectionless ELF and extended numbering | PASS |
| A26 | Normalize dependencies, imports, and exports | PASS |
| A27 | Test entropy values of 0, 8, and null | PASS |
| A28 | Verify synthetic marker counts | PASS |
| A29 | Display non-UTF-8 and control characters safely | PASS |
| A30 | Verify feature provenance and partial-result semantics | PASS |
| A31 | Test Capstone with a synthetic mov/ret fixture | PASS |
| A32 | Enforce decode ranges and instruction limits | PASS |
| A33 | Return partial results for truncated instructions | PASS |
| A34 | Verify executable spans are file-backed | PASS |
| A35 | Compare selected addresses between Ghidra and Capstone | BLOCKED |
| A36 | Verify Ghidra/JDK compatibility and run a headless smoke test | PASS |
| A37 | Compile the export script and verify controlled termination | PASS |
| A38 | Compare entry points of known O0 functions | PASS |
| A39 | Label uncertainty for O2 and stripped binaries | PASS |
| A40 | Prevent publication on timeout or incomplete export | PASS |
| A41 | Verify CFG node IDs and edge reference integrity | PASS |
| A42 | Verify the graph for a known branch fixture | PASS |
| A43 | Handle loops and self-loops correctly | PASS |
| A44 | Handle indirect or unknown targets and partial graphs | PASS |
| A45 | Enforce graph size limits and render safely | PASS |
| A46 | Verify direct call sites | PASS |
| A47 | Represent recursion as a self-edge | PASS |
| A48 | Represent unresolved calls with a null target | PASS |
| A49 | Keep data cross-references out of the call graph | PASS |
| A50 | Test duplicate call sites and IDs | PASS |
| A51 | Verify feature histograms and instruction counts | PASS |
| A52 | Verify feature schema version and deterministic ordering | PASS |
| A53 | Distinguish null and partial feature results | PASS |
| A54 | Verify deterministic binary-local IDs and address types | PASS |
| A55 | Test the consumer contract for Diffing and Forensics | PASS |
| A56 | Verify atomic job claims with two competing workers | PASS |
| A57 | Terminate the process tree on timeout | PASS |
| A58 | Run negative tests for output, log, and disk limits | PASS |
| A59 | Verify SQLite foreign keys and publication | PASS |
| A60 | Reconcile crashes and orphaned output and give retries new IDs | PASS |
| A61 | Verify the CLI exit-code contract | PASS |
| A62 | Test API health, UUIDs, 404 responses, and partial results | PASS |
| A63 | Verify HTML escaping and offline static assets | PASS |
| A64 | Bind to loopback and reject arbitrary paths | PASS |
| A65 | Verify JSON and HTML export hashes and schema | PASS |
| A66 | Record unit, contract, native, and adapter test evidence | PASS |
| A67 | Check the target of 25 builds and identify blocked builds | PASS |
| A68 | Define ground truth for precision and recall | PASS |
| A69 | Measure wall time, RSS, and timeouts | PASS |
| A70 | Pin CI SHAs, verify the lock, and scan secrets and licenses | PASS |
| A71 | Verify a clean clone and reinstall | PASS |
| A72 | Check isolated VM egress and host mounts | BLOCKED |
| A73 | Generate PE and ELF reports end to end | BLOCKED |
| A74 | Verify the release manifest, SBOM, and SHA256SUMS | PASS |
| A75 | Review the demo, documentation, known limitations, and approval | PASS |

## Part 01 final verification

| ID | Verification | Observed evidence |
| --- | --- | --- |
| A01 | Reviewed README against the booklet's scope and non-goals. | The README defines approved educational use, PE32+/ELF64 x86-64 support, exclusions, and the status of runtime acceptance. |
| A02 | Reviewed the architecture, eight ADRs, and threat model against the booklet. | The decisions cover the designated engines, reader boundary, VM, evidence publication, JSON contract, and SQLite. The six documented risks have corresponding controls and verification boundaries. |
| A03 | Extracted the booklet with `pdftotext -layout` and compared the numbered branch mappings and Appendix B criteria. | All 15 branch mappings matched. All 75 original criterion IDs and definitions reconciled before English translation. A06–A75 were `NOT RUN` at Part 01 delivery. |
| A04 | Ran `python3 -m unittest discover -s tests/contracts -v` and `python3 -S -m unittest discover -s tests/contracts -p test_config.py`. | 18 tests passed, including 11 configuration tests and seven tests covering both Draft 2020-12 schemas. The 11 configuration tests also passed with site packages disabled. Tests covered defaults, unknown and missing keys, invalid types, negative budgets, zero timeouts and workers, networking, and effective configuration hashing. |
| A05 | Checked GitHub repository metadata, `git ls-remote --symref origin HEAD`, `git check-ignore --stdin`, and the historical repository policy (`AGENTS.md` at the tested revision). | GitHub reported `private` and `main`. All 19 excluded paths and six visible paths matched expectations. The repository policy prohibits committing secrets and personal information. |

The first verification recorded A05 as `FAIL` while GitHub reported public visibility. The user changed the visibility to private. The repeat and final checks both verified the private setting.

See the [Part 01 development record](development/part-01.md) for commands and delivery scope. Runtime acceptance remains pending.


## Part 02 verification

| ID | Status | Observed evidence |
| --- | --- | --- |
| A06 | `BLOCKED` | All three profiles match the booklet, and the Ubuntu 24.04 [VM runbook](runbooks/vm-setup.md) is available. No access to the user's actual VM. The recorded hosted Debian inventory does not establish guest isolation or allocation. |
| A07 | `PASS` | Stable Linux CPython 3.12 dependency lock resolved and checked. Installed 36 hash-checked wheels offline, and checked dependency consistency and the C++17 build. Ghidra 12.2 and Temurin 25.0.5.1+2 archive digests matched official release metadata. A target-free launch reached usage. The [tool lock](../tools.lock.json) distinguishes verified, observed-only, and unavailable tools. |
| A08 | `PASS` | `python3 scripts/fixture.py build-elf` built O0, O2, and a separate stripped copy. GCC and reference utilities exited successfully. The local build record includes exact commands, ELF metadata, symbol references, hashes, and sizes. |
| A09 | `BLOCKED` | The Windows pipeline is available, but the recorded hosted Debian environment has neither MSVC x64 nor a pre-existing verified cross-compiler. The Windows build entry point stopped with exit 2. No PE build or measured digest is available. |
| A10 | `PASS` | The three actual approved ELF artifacts passed manifest generation and integrity verification against the unchanged schema. Source expectations, symbol observations, optimization uncertainty, and stripped limitations are documented. PE evidence awaits A09. |

The complete 18-test Part 01 baseline passed. The final combined run passed 35 distinct tests with no skips and the native compile-only CTest passed. A11–A75 were `NOT RUN` at Part 02 delivery. For observed digests, commands, and environment limitations, see the [Part 02 verification record](development/part-02.md).

Open environment-dependent checks and conditional Part 03 source prerequisites are recorded in the [deferred runtime validation register](deferred-runtime-validation.md).


## Part 03 verification

| ID | Status | Observed evidence |
| --- | --- | --- |
| A11 | `PASS` | Accepted trusted IDs and rejected unknown and duplicate IDs, invalid authorization, malformed and oversized JSON, and incompatible manifest fields. |
| A12 | `BLOCKED` | Linux passed absolute and traversal path rejection, descriptor pinning, intermediate and direct symlink rejection, invalid permissions, and special-file rejection. Real Windows reparse-point and ACL validation remain pending. |
| A13 | `PASS` | Hash and declared-size mismatch, premature EOF, and post-copy size checks prevented snapshot publication. |
| A14 | `PASS` | The checked reader and compile contract passed in Debug and Release and with ASan/UBSan. Native checks exercise bounds, overflow, narrowing, zero lengths, invalid stream state, short reads, and signatures. |
| A15 | `PASS` | Three approved source artifacts retained their bytes, sizes and modification metadata. Their snapshots matched the manifest. Tests covered the streaming budget, interruption, publication and cleanup errors, no-overwrite behavior, preserved unrelated files, and rejection of relaxed snapshot permissions or inconsistent evidence. |

A06 and A09 remain `BLOCKED`. A16–A75 were `NOT RUN` at Part 03 delivery. See [Part 03 evidence](development/part-03.md) and the [deferred runtime register](deferred-runtime-validation.md).


## Part 04 verification

| ID | Status | Observed evidence |
| --- | --- | --- |
| A16 | `BLOCKED` | No approved compiler-generated PE x64 image or verified cross-compiler was available. Locked LIEF executed on project-authored synthetic structures only. |
| A17 | `BLOCKED` | The synthetic entry and raw-offset checks passed. No real PE fixture or independent output was available for reference agreement. |
| A18 | `PASS` | Truncated DOS, signature, COFF, optional header, and bounded section-table tests returned controlled errors. Integration checked rejection before worker execution. Additional synthetic cases exercised low-alignment section consistency. |
| A19 | `PASS` | ARM64, PE32 and other unsupported magic values returned controlled errors. |
| A20 | `PASS` | File-backed, invalid, header, empty-boundary, virtual-only, overlapping, and ambiguous mappings were exercised, including certificate file-offset alignment and disjoint bounds. |

A06, A09 and A12 remain `BLOCKED`. A21–A75 were `NOT RUN` at Part 04 delivery. See the [Part 04 development record](development/part-04.md) and [deferred validation register](deferred-runtime-validation.md).


## Part 05 verification

| ID | Status | Observed evidence |
| --- | --- | --- |
| A21 | `PASS` | Locked LIEF 0.17.6 extracted schema-valid metadata from the approved O0, O2 and stripped x86-64 ELF fixtures. All snapshot digests, sizes and inode checks passed. |
| A22 | `PASS` | GNU readelf 2.44 matched header fields, all four `PT_LOAD` rows per fixture, all 102 section rows across the fixture family, and the independently calculated entry offsets. |
| A23 | `PASS` | Bounded structural tests rejected ELF32, big-endian ELF, ARM and AArch64 with controlled errors. |
| A24 | `PASS` | Positive and negative cases verified exact-end and zero-length translation, bounds, ambiguous and identical overlaps, memory-only tails and unsigned arithmetic. All three real `.bss` sections have null file spans. |
| A25 | `PASS` | LIEF extracted a sectionless synthetic `ET_DYN` with a zero entry and observed SONAME. Extended numbering sentinels produced the stable `ELF_UNSUPPORTED_VARIANT` result. |

All 127 distinct Python contracts passed in the final audit. Both native CTests passed in Debug, Release and ASan/UBSan builds. The shared PE and ELF worker failure and resource checks passed. A06, A09, A12, A16 and A17 remain `BLOCKED`. A26–A75 were `NOT RUN` at Part 05 delivery. [Part 05 development record](development/part-05.md) · [Deferred runtime validation](deferred-runtime-validation.md)


## Part 06 verification

| ID | Status | Observed evidence |
| --- | --- | --- |
| A26 | `PASS` | All three approved ELF builds matched GNU readelf for static libraries and dynamic symbol roles. Actual LIEF parsed named, ordinal and forwarded records from an inert PE structure. PE delay-load is explicitly unsupported. Exact duplicates normalize deterministically, and same-name symbols preserve distinct source positions. Real PE evidence remains deferred. |
| A27 | `PASS` | Contracts verified 0, 8, null and a mixed distribution. Independent reference calculations matched 96 nonempty ELF samples. NOBITS remained null with zero sampled bytes. |
| A28 | `PASS` | Synthetic tests verified exact case, adjacent, absent and truncated markers, including a match across a 64 KiB position. Both real ELF marker counts were zero in all three files. |
| A29 | `PASS` | Contracts verified unavailable invalid UTF-8, overlong and missing values, reversible escaping of controls and distinct literal escapes. Actual PE evidence showed an escaped control and partial coverage when LIEF discarded a malformed import. Noncanonical worker display values are rejected. |
| A30 | `PASS` | Offline validation and contract tests verified subject identity, provenance, source versions and scopes, and complete, partial and unknown feature results within a partial run. |

A06, A09, A12, A16 and A17 remain `BLOCKED`. A31–A75 were `NOT RUN` at Part 06 delivery. [Part 06 development record](development/part-06.md) · [Deferred runtime validation](deferred-runtime-validation.md)


## Part 07 verification

| ID | Status | Observed evidence |
| --- | --- | --- |
| A31 | `PASS` | Locked Capstone decoded the booklet's mov/ret vector into two contiguous instructions and six decoded bytes. |
| A32 | `PASS` | Invalid byte lengths and overflow were rejected. Actual worker tests verified the 256-instruction range cap and a shared three-instruction budget across two ranges. |
| A33 | `PASS` | The truncated test vector retained a five-byte prefix and reported `UNDECODABLE_OR_TRUNCATED` at the first undecoded address. |
| A34 | `PASS` | Independently bounded ranges matched GNU tools on both unstripped ELF fixtures. Synthetic PE tests verified executable file-backed ranges, rejecting padding, virtual tails and permission mismatches. |
| A35 | `BLOCKED` | GNU objdump corroborated 50 instructions. Genuine Ghidra instruction evidence is required separately. |

All 168 Python contracts and both native CTests in each build profile passed in the final audit. Verified instruction-byte backing, exact and zero remaining instruction budgets and live Linux worker resource limits passed. A06, A09, A12, A16 and A17 remain `BLOCKED`. A36–A75 were `NOT RUN` at Part 07 delivery. [Part 07 development record](development/part-07.md) · [Deferred validation](deferred-runtime-validation.md)


## Part 08 verification

| ID | Status | Observed evidence |
| --- | --- | --- |
| A35 | `BLOCKED` | Genuine Ghidra and Capstone matched 50 selected instructions across O0 and O2 in Debian. The approved isolated Ubuntu VM comparison remains pending. |
| A36 | `PASS` | Pinned Ghidra 12.2 and Temurin 25.0.5.1+2 passed local headless runs on all three approved ELF fixtures. |
| A37 | `PASS` | The reviewed Java exporter compiled and ran through the headless post-script lifecycle. Controlled termination passed for descendants remaining after both successful and failed launcher exits. |
| A38 | `PASS` | All three expected O0 function entries matched independent GNU nm 2.44 observations. |
| A39 | `PASS` | O2 results retain candidate provenance. The stripped file retains inferred candidates and lacks verified source-attributed Capstone ranges. |
| A40 | `PASS` | A real one-second Ghidra analysis timeout and tests of missing, truncated, oversized, linked or inconsistent exports prevented returning analysis evidence. |

A06, A09, A12, A16 and A17 remain `BLOCKED`. A41–A75 were `NOT RUN` at Part 08 delivery. [Part 08 development record](development/part-08.md) · [Deferred validation](deferred-runtime-validation.md)


## Part 09 verification

| ID | Status | Evidence |
| --- | --- | --- |
| A41 | `PASS` | Three approved ELF reports passed the existing analysis schema. CFG checks verified unique block IDs, function ownership, source sites, ranges and internal endpoints. Synthetic records with invalid identities, references, ownership, flow types or ranges were rejected. |
| A42 | `PASS` | GNU nm independently confirmed the O0 `classify` entry. GNU objdump agreed with all six block boundaries and the two conditional branches and their fallthroughs. |
| A43 | `PASS` | The approved O0 `sum_small` had a verified backward edge and a directed cycle. A synthetic self-loop was preserved and counted. |
| A44 | `PASS` | Synthetic indirect, unknown, external, interprocedural and exceptional observations stayed separate from resolved internal edges. Unresolved targets were null and complexity was unavailable. The three approved ELF runs yielded no unresolved destination records. Secondary entries, terminating calls and collapsed parallel transfers withheld complexity in focused tests. |
| A45 | `PASS` | Live headless checks stopped at two blocks and one edge in separate budget-limited runs. Export tests enforced JSONL size caps and completion rules. Structured output displayed 200 nodes, summarized 201 and kept HTML, DOT-like text, quotes, Unicode and controls as data. |

A06, A09, A12, A16, A17 and A35 remain `BLOCKED`. A46–A75 were `NOT RUN` at Part 09 delivery. [Part 09 development record](development/part-09.md) · [Deferred validation](deferred-runtime-validation.md)


## Part 10 verification

| ID | Status | Evidence |
| --- | --- | --- |
| A46 | `PASS` | GNU nm and objdump independently verified both O0 calls from `main`, to `classify` and `sum_small`. |
| A47 | `PASS` | The approved compiler-generated recursion control preserved one `accumulate` self-edge. GNU disassembly independently verified its source and target. |
| A48 | `PASS` | GNU disassembly independently confirmed the actual indirect callback in `invoke`. Its callee and target stayed null. Synthetic cases covered explicit external references and missing direct references. |
| A49 | `PASS` | All four live reports retained data xrefs separately. Their call xref IDs matched exactly the call observations. Synthetic tests covered unsupported and unbacked targets. |
| A50 | `PASS` | The compiled control retained two separate `main` to `accumulate` call sites. Synthetic checks verified duplicate collapse, distinct references at one site, and stable binary-scoped identities. |

A06, A09, A12, A16, A17 and A35 remain `BLOCKED`. A51–A75 were `NOT RUN` at Part 10 delivery. [Part 10 development record](development/part-10.md) · [Deferred validation](deferred-runtime-validation.md)


## Part 11 verification

| ID | Status | Evidence |
| --- | --- | --- |
| A51 | `PASS` | GNU objdump matched the selected Capstone tuples and the retained function histograms on O0, O2 and the compiled control. Tests covered exact duplicate instructions and divergent histogram totals. |
| A52 | `PASS` | The dedicated v1 schema and both consumers validated the exports. Permuted evidence yielded identical bytes within each run. Two actual O0 runs yielded identical payload digests. |
| A53 | `PASS` | Stripped instructions remained unknown and null. Synthetic partial decoding retained a subset and the reader rejected partial coverage marked complete. A missing call-site observation prevented a complete call count. Verified complete call and CFG scopes kept true zero values. |
| A54 | `PASS` | Tests verified stable binary and address-scoped IDs, previous ID mapping, executable coverage, canonical ordering and distinct PE RVA, ELF link-time VA and file offsets. |
| A55 | `PASS` | Independent consumer entry points read all four real reports. Tests verified minor and patch compatibility, unsupported major rejection and unknown build and runtime mapping values. |

A06, A09, A12, A16, A17 and A35 remain `BLOCKED`. A56–A75 were `NOT RUN` at Part 11 delivery. [Part 11 development record](development/part-11.md) · [Deferred validation](deferred-runtime-validation.md)

## Part 12 verification

| Criterion | Result | Evidence |
| --- | --- | --- |
| A56 | `PASS` | Two independent SQLite connections claimed one queued job exactly once. With two queued jobs and an explicit test limit of two, the workers received distinct claims. The default capacity of one, stale token rejection, lock contention and rollback also passed. |
| A57 | `PASS` | Real Linux tests demonstrated deadline cleanup and reaping of nested children in separate sessions and cleanup on controller failure. A live ELF job with a one-second deadline recorded TIMEOUT and no published result. Descendants retaining output descriptors were also reaped. An injected confirmation failure retained the marker and reserved the worker slot. The scope is the supported development process tree. |
| A58 | `PASS` | Tests rejected a log flood, a shared capture overrun, an oversized export and sampled scratch disk and RSS overruns. Scratch and aggregate RSS checks use sampling. |
| A59 | `PASS` | Each connection enabled foreign keys. All four approved ELF jobs produced indexed PARTIAL bundles which passed offline contract, snapshot, artifact and manifest checks. The reader rejected missing, unexpected, linked or altered artifacts and an invalid payload digest even when the artifact hashes matched. |
| A60 | `PASS` | A claimant killed after claim was recovered and fenced. Injected staging, post-rename and reconciliation failures confirmed rollback, orphan quarantine, safe repeat reconciliation and immutable terminal attempts. A live O0 retry used a fresh UUID and reproduced the original feature payload hash. |

A06, A09, A12, A16, A17 and A35 remain `BLOCKED`. A61–A75 were `NOT RUN` at Part 12 delivery. [Part 12 development record](development/part-12.md) · [Deferred runtime validation](deferred-runtime-validation.md)

## Part 13 verification

| Criterion | Result | Evidence |
| --- | --- | --- |
| A61 | PASS | The installed CLI returned all six exit codes. Four approved ELF jobs exited 5 under their own UUIDs. Successful retrieval of verified PARTIAL evidence exited 0. |
| A62 | PASS | TestClient and real HTTP verified health 200, invalid UUID 422, unknown UUID 404 and verified PARTIAL 200. Pending, rejected, failed, timed-out and corrupt cases were checked separately. |
| A63 | PASS | Autoescape and visible control-character handling passed. Reports required only a hash-allowlisted local stylesheet, with no scripts or remote assets. Offline and served CSP checks passed. |
| A64 | PASS | Both real sessions bound to 127.0.0.1:8765 and shut down cleanly. Tests rejected non-loopback binding, unexpected Host, arbitrary-path requests and unsupported methods. |
| A65 | PASS | Four real JSON and HTML exports passed exact output SHA-256 checks. The offline JSON schema, source manifest, nested evidence and feature payload digests were verified. |

A06, A09, A12, A16, A17 and A35 remain `BLOCKED`. A66–A75 were `NOT RUN` at Part 13 delivery. [Part 13 development record](development/part-13.md) · [Deferred runtime validation](deferred-runtime-validation.md)

## Part 14 verification

| Criterion | Result | Evidence |
| --- | --- | --- |
| A66 | PASS | All 303 Python tests passed serially. Supported GNU, LIEF and Capstone comparisons passed. Debug, Release and ASan/UBSan native CTest each passed 2/2. Python branch coverage was 78.83%. |
| A67 | PASS | The matrix accounted for 25 build positions. Fifteen verified ELF artifacts were built and ten Windows positions remained BLOCKED. This accepts the planned matrix and its blocked-build accounting. |
| A68 | PASS | Independent GNU symbols and static mappings established function truth. The matrix scored 58 TP, 0 FP and 5 FN. Four manually checked CFG references supplied 16 matched edges. |
| A69 | PASS | Sixty serial ELF runs supplied wall time, sampled tree RSS and job status. All completed as PARTIAL. No timeouts or failures were observed in this campaign. |
| A70 | PASS | Official Git refs verified all action pins. Hash-verified dependency checks, the refreshed PyPI audit, secret scan and license policy checks passed locally. Hosted workflow execution is tracked separately. |

A06, A09, A12, A16, A17 and A35 remain `BLOCKED`. A71–A75 were `NOT RUN` at Part 14 delivery. [Part 14 development record](development/part-14.md) · [Deferred runtime validation](deferred-runtime-validation.md)

## Part 15 verification

| Criterion | Result | Evidence |
| --- | --- | --- |
| A71 | PASS | Clean candidate checkout, hash-verified reinstall, installed CLI, native build and approved ELF reports. |
| A72 | BLOCKED | The approved isolated Ubuntu VM and its egress and host-boundary checks are outstanding. |
| A73 | BLOCKED | Approved ELF end-to-end results are recorded. Genuine MSVC PE reports in the supported isolated environment are outstanding. |
| A74 | PASS | Verified private source archive, versioned manifest, CycloneDX SBOM, sample reports and complete SHA256SUMS. |
| A75 | PASS | The previously verified demo, troubleshooting, limitations and handover are complete. The owner approved the private source-candidate handover at final closeout. |

At Part 15 delivery, 66 criteria passed and nine were blocked. The owner subsequently approved the demonstrated private source-candidate handover and concluded active development at v1.0.0-rc.1. The approval closes A75. Ubuntu VM, Windows secure-access development, genuine PE evidence and other runtime work are deferred to future maintainers or users. [Final verification record](development/part-15.md) · [Known limitations](../known-limitations.md)

**Closeout totals:** 75 criteria. PASS 67, FAIL 0, BLOCKED 8, NOT RUN 0. Stable release remains blocked.
