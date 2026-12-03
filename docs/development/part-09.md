# Part 09 development record

Part 09 was implemented locally on `feature/cfg` from `main` at `d1f1fa08b45da6f7baee91beaa7e285920e6d97f`. GitHub reported that PR #8 was merged into `main`, that the repository was private, and that `main` was the default branch. The requirements were checked against pages 24–25 and Appendix B of the technical booklet v0.1. The worktree was clean before the branch was created.

## Design and implementation

- Ghidra's reviewed exporter uses `BasicBlockModel` with `CodeBlock.getDestinations(monitor)` in version 2. It emits function, block and destination evidence in one headless job per extraction. Standalone function export keeps version 1. Ghidra and post-analysis reference tools read approved snapshot bytes through the existing trust checks.
- The validator checks raw address spaces, function and block identities, source sites, unique entries, executable file mappings and full discontiguous bodies. It retains raw ranges and limitations when it cannot validate a block for the graph. It resolves destinations only via an address index for the owning function. A checksum, size and inode check protects the original snapshot and private Ghidra copy.
- The existing schema remains unchanged. The core `cfgs` field carries the contiguous, file-backed projection. The namespaced `binarylab.cfg` extension retains observed ranges, raw and normalized addresses, provenance and separate flow classifications. Graph completeness reflects the evidence available for that candidate. Overall analysis remains partial.
- The existing bounded execution profile applies. Tests exercised malformed and missing footers, analysis and worker timeout publication failures, oversized exports, lower global limits and snapshot substitution. The structured renderer escapes labels, accepts up to 200 nodes and summarizes larger graphs.

## Approved ELF results

The Debian development runs used Ghidra 12.2, Temurin 25.0.5.1+2, NetworkX 3.7, Capstone distribution 5.0.9, LIEF 0.17.6 and GNU Binutils 2.44. The tested Java exporter compiled with the locked JDK against the installed Ghidra API and ran as the headless post-script. Each default extraction used the approved Part 02 manifest and one analysis per fixture. The three snapshot digests, sizes and inode identities were reverified. The source and fixture hashes also matched the Part 08 records.

| Fixture | Size | SHA-256 |
| --- | ---: | --- |
| score-elf-o0 | 17,200 | `f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63` |
| score-elf-o2 | 17,552 | `70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf` |
| score-elf-stripped | 14,384 | `227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936` |

| Fixture | Observed / normalized functions | Verified blocks | Observed / internal edge records | Unresolved destinations | Complete / partial / unavailable graphs |
| --- | ---: | ---: | ---: | ---: | ---: |
| score-elf-o0 | 21 / 11 | 31 | 48 / 27 | 0 | 6 / 5 / 5 |
| score-elf-o2 | 21 / 11 | 25 | 38 / 18 | 0 | 6 / 5 / 5 |
| score-elf-stripped | 21 / 11 | 31 | 48 / 27 | 0 | 6 / 5 / 5 |

Each run observed five external functions and five unresolved internal candidates in the Part 08 function evidence. The external functions are outside CFG ownership. The five unresolved candidates account for the unavailable graphs. The remaining observed transfers in fixture order were 11/9/11 calls, 9/10/9 returns and one other terminal transfer per fixture. No exact duplicates were observed. Absence of unresolved destination records applies to these exported observations. Synthetic tests exercise the indirect, unknown, external and exceptional cases. The O0 and O2 Ghidra and Capstone comparison matched 37 and 13 selected instructions respectively.

GNU nm confirmed the O0 candidates `classify` and `sum_small`. GNU objdump independently checked all ten selected block boundaries and nine jump or conditional fallthrough observations. It also checked the instruction adjacency for both other fallthrough records.

| Candidate | ELF link-time entry | Observed nodes / internal pairs | Cycle / self-loops | Complexity |
| --- | --- | ---: | --- | --- |
| O0 classify | `0x1129` | 6 / 7 | no / 0 | 3 |
| O0 sum_small | `0x1151` | 4 / 4 | yes / 0 | 2 |
| O2 classify | `0x1140` | 3 / 2 | no / 0 | 2 |
| O2 sum_small | `0x1160` | 1 / 0 | no / 0 | 1 |

In O0 `classify`, the conditional instruction at `0x1134` targets `0x113d` and falls through to `0x1136`. The conditional at `0x1141` targets `0x114a` and falls through to `0x1143`. In O0 `sum_small`, the conditional at `0x1173` targets `0x1165` and falls through to `0x1175`. In the approved O2 artifact the `sum_small` candidate has one observed block and no cycle. These differences are observations about the measured artifacts. The stripped run retained analysis-derived addresses and did not attribute the candidates to the selected source names.

The booklet's separate synthetic example produced five nodes, four unique endpoint pairs, one weak component and no cycle. Adding one synthetic exit and three synthetic return edges gave `N=6`, `E=7`, `P=1` and `M=3`. A separate self-loop test preserved one self-loop. Graph completeness and measured complexity concern the observed static model.

## Verification

| Check | Result |
| --- | --- |
| `python3 -m unittest discover -s tests/contracts -v` | 188 inherited and 16 Part 09 contracts passed |
| `ruff check .`, `uv lock --check --offline`, `uv pip check` | Passed. The installed environment was consistent. |
| Native Debug, Release and ASan/UBSan CTest | 2/2 per profile with warning checks enabled |
| `python3 scripts/fixture.py verify` | Three approved entries verified |
| `python3 -m scripts.verify_elf_metadata`, `python3 -m scripts.verify_static_features` and `python3 -m scripts.verify_disassembly` | Actual read-only ELF reference regressions passed. The Python contracts covered synthetic PE. |
| `python3 -m scripts.verify_ghidra` and `python3 -m scripts.verify_cfg` with approved tool paths | Three standalone version 1 runs and three version 2 CFG runs. The reports retained the function identities and selected comparison results. |
| Live lower CFG budgets | Separate O0 jobs finalized at exactly two blocks and one edge. Each reported limited coverage and null complexity. |
| Existing schema, reference integrity and `git diff --check` | Passed |

The acceptance matrix records A41–A45 as PASS. The approved ELF runs and synthetic cases are identified separately above. A06, A09, A12, A16, A17 and A35 remain BLOCKED. A46–A75 remain NOT RUN. The local audit did not execute, patch or download executable fixtures and did not start Part 10. Real PE CFG coverage remains dependent on compiler-generated PE fixture approval. The offline VM and real Windows checks remain separate gates. [Acceptance matrix](../acceptance.md) · [CFG runbook](../runbooks/cfg.md) · [Part 10 prerequisites](../deferred-runtime-validation.md#part-09-local-observations-and-part-10-prerequisites)

## Final delivery audit

The audit tightened validation of Ghidra flow-type and category pairs, conflicting destination and reference entries, and blocks without any intersection with their claimed function body. Known transfers into secondary entries and terminating calls make completeness partial. When multiple distinct internal transfers collapse to one directed pair, the graph retains the observations and withholds a definite complexity value. All six focused regressions passed, covering those cases, invalid export order and counts, unexpected trailing records, and structured rendering of HTML, DOT-like text, quotes, Unicode, newlines and control characters.

The 204-test starting suite passed before the corrections. The final run passed 210 unique Python tests, including the 204 starting tests and six added cases. Repository-wide Ruff, the offline lock check, a dependency sync dry run and the installed dependency consistency check passed. Debug, Release and ASan/UBSan each passed two native CTests. Sanitizer coverage applies to C++. The actual approved ELF metadata, static-feature and Capstone reference regressions passed. Synthetic PE contracts passed as part of Python verification.

Three genuine runs of each exporter version agreed on normalized function identities, address mappings and selected Ghidra–Capstone evidence. A separate check validated the unchanged schema, configuration hash and binary identity, and recomputed graph counts, weak components, cycles and self-loops without NetworkX. It independently rebuilt the O0 graphs from GNU disassembly and reproduced complexity 3 for `classify` and 2 for `sum_small`. The topology and fixture totals above were reproduced. Separate reduced-budget headless checks stopped at two blocks and one edge and produced reference-safe partial results. A one-second Ghidra worker deadline returned `GHIDRA_WORKER_TIMEOUT`, produced no evidence, and preserved the reverified snapshot. The Python publication cases separately exercised simulated worker failures and incomplete exports.

The review covered the complete proposed diff. The approved fixture source and fixture artifacts retained their sizes, digests and inode identities. Generated files, raw logs, snapshots and temporary Ghidra projects remained in ignored or private working directories.
