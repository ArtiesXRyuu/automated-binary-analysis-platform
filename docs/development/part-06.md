# Part 06 · Static features

The private repository defaults to `main`. Part 05 PR #5 was merged into `main` at `028fe2ac9093fa6c8c4eb6eeacde6ae4f5f5fa43`. The local `feature/static-features` branch uses that base. The work follows the technical booklet v0.1 pages 18–19 and Appendix B.

The feature adapter uses a dedicated LIEF worker so PE and ELF metadata-only workers keep their prior settings. The observed LIEF distribution is `0.17.6` and the module build is `0.17.6-08dc3b7f`. The ELF worker uses `dynamic_entries`, `dynamic_symbols`, symbol binding, visibility, type, section index and optional version auxiliary names. The PE worker uses import descriptors, import entries, the export table and forwarded-export details. A controlled PE test showed that LIEF can omit an import with invalid name bytes before the reporting layer can observe it. Another name containing a terminal escape was safely escaped. Declared PE tables use partial coverage for observed records and report the name acquisition limitation. [Normalization and evidence contract](../runbooks/static-features.md)

## Approved ELF fixtures

The existing Part 02 artifacts were reused. `python3 scripts/fixture.py verify` passed before and after comparison. The approved source `fixtures/src/score.c` has SHA-256 `2ba63734b670a6beacb970532c6c4e6ecd71f71fae9733360e5b69cf43b70eac`. The existing build record identifies GCC 14.2.0 for x86-64 Linux. Sizes, digests, inode IDs and modification times of the source and artifacts agreed before and after. The local evidence records run IDs, binary IDs and the effective configuration SHA-256 `eb260269811ede708d3b56eb941e5f16604c828e0f6c37c5b2d39bf51709989a`.

| Fixture | Bytes | SHA-256 | Library / import / export | Text sample bytes | Text entropy, bits per byte |
| --- | ---: | --- | --- | ---: | ---: |
| `score-elf-o0` | 17200 | `f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63` | 1 / 5 / 0 | 341 | 5.378002496 |
| `score-elf-o2` | 17552 | `70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf` | 1 / 5 / 0 | 294 | 5.019183451 |
| `score-elf-stripped` | 14384 | `227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936` | 1 / 5 / 0 | 341 | 5.378002496 |

Each fixture had a `DT_NEEDED` entry for `libc.so.6`. The five dynamic imports were `__libc_start_main@GLIBC_2.34`, `__cxa_finalize@GLIBC_2.2.5`, `_ITM_deregisterTMCloneTable`, `_ITM_registerTMCloneTable` and `__gmon_start__`. All five had unknown library associations in the report. Both marker counts were zero in every ELF. Synthetic cases verified adjacent markers, exact case, a truncated marker and a match crossing a 64 KiB file position.

The independent verifier ran GNU readelf 2.44 with `-d -W`, `--dyn-syms -W`, `-S -W` and `-l -W` via each verified snapshot descriptor. All 12 calls exited 0. Linkage roles, names, versions and symbol traits agreed. Permissions matched 102 section rows and 42 program headers. An independent byte-frequency calculation agreed on 96 sampled sections. Six sections had no sample, including the three `.bss` spans with zero sample bytes and null entropy. The reference calculation checked 4,507, 4,647 and 2,208 sampled bytes respectively across the O0, O2 and stripped files. Snapshots passed final digest and inode verification. The sanitized record is in ignored `workspace/static-features-part06-final.json`.

## Synthetic PE and regression

The inert PE structure ran through the actual worker. The parser reported one imported DLL, one named and one ordinal import, and three exports including an ordinal-only and a forwarded export. The physical section sample was 512 bytes. Another structure reported a delay-import directory as unsupported. Mocked ELF observations exercised defined, protected symbols and exclusion of hidden, local and file symbols. The approved ELF builds contained zero matching dynamic exports. The compiler-generated PE workflow remains deferred.

| Check | Observed result |
| --- | --- |
| Initial regression | 127 inherited Python tests, Release CTest 2/2 and Ruff passed. |
| Final Python contracts | 149 distinct tests passed, including all 145 pre-audit contracts and four final-audit additions. No failures or skips. |
| Reference verifier | Three real approved ELF fixtures passed the independent comparison. Twelve static-feature reference calls and 15 standalone metadata reference calls passed using bounded output collection. |
| Native Debug, Release and ASan/UBSan | Both distinct native CTests passed in all three builds using GNU 14.2.0 with strict warnings. The sanitizer build instrumented C++ only. |
| Dependencies and lint | Offline lock and environment synchronization, consistency for 36 packages and repository-wide Ruff passed. |

The worker tests cover digest mismatch, canonical inode replacement, controlled process failure, bounded output and result structure. The final audit fixed the loss of same-name symbol entries by preserving their source positions. The parent now validates canonical name escapes in the worker response. A bounded dual-stream collector replaces unbounded reference-tool output capture. The audit added dedicated tests for symbol identity, display encoding, the aggregate output cap and the feature worker's live Linux resource limits. The final evidence was checked against the existing schema. The standalone metadata outputs remain unchanged. The review found no generated artifacts or sensitive logs in the proposed changes. No target execution, external sample download, dependency resolution through a runtime loader or general-purpose strings extraction occurred.

A26–A30 passed for the local Part 06 scope. A26 includes real ELF and synthetic PE evidence. A06, A09, A12, A16 and A17 remain blocked. A31–A75 remain `NOT RUN`. [Acceptance matrix](../acceptance.md) · [Deferred runtime validation](../deferred-runtime-validation.md)
