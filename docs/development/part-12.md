# Part 12 · SQLite job lifecycle and evidence store

## Scope and environment

This local implementation uses the private repository's `feature/job-store` branch based on `main` at `bffb35e4d018e5d1505844334401624b945d6500`, the merge of PR #11. The source scope follows the technical booklet v0.1, pages 30–31 and Appendix B. The development environment ran CPython 3.12.14 with SQLite 3.53.1, Ghidra 12.2, Temurin 25.0.5.1+2, Capstone 5.0.9, LIEF 0.17.6, and NetworkX 3.7. The three approved score ELF inputs retained their recorded SHA-256, size and inode. The fourth fixture uses the existing Part 10 educational control source and manifest builder. Its output and private manifest reside in the ignored workspace.

## Implementation

The store uses the standard-library SQLite driver with version 1 STRICT tables, a schema compatibility check, foreign keys and terminal-state triggers. Claim ordering is creation UTC then run UUID. Each claim is transactional and fenced. The trusted Linux guardian holds a supervisor lease and launches the reviewed, fixed analysis worker without granting it publication authority. Both analysis and feature evidence come from one static run of the existing pipeline.

The controller owns snapshot revalidation, contract checks, atomic no-overwrite directory publication and the terminal SQL transaction. A reader requires a committed row and verifies the separate manifest, artifact and feature payload hashes. Recovery takes an exclusive lease, retains unconfirmed cleanup markers and quarantines orphaned or corrupted evidence. See the [job store runbook](../runbooks/job-store.md) for lifecycle, budget and backup details.

Initial verification found two Linux compatibility problems. Moving a read-only directory across parents failed on the development filesystem. The controller now stages in a private writable directory, then locks down the renamed directory before committing its index record. The development procfs did not expose per-task child lists. The guardian uses procfs parent links plus PID start times and verifies child reaping before clearing its marker. Separate-session lifecycle probes and the real worker checks were rerun with these changes.

## SQLite, process and recovery checks

Two independent SQLite connections racing for one queued row produced one claim. With two queued rows and the explicit test-only capacity of two, each worker received a distinct claim. Production capacity remained one. The tests verified oldest-first ordering, foreign keys, lock contention, transaction rollback, rejection of incompatible and altered schemas, snapshot inode replacement, stale fencing tokens and immutable terminal attempts.

Real Linux processes verified the cumulative deadline, termination and reaping of two nested descendants in independent sessions, controller exit cleanup, failure of a top-level process that leaves running children, shared capture accounting, log flooding, and sampled scratch and RSS rejection. The tests used benign Python processes. The development environment provided no dedicated containment cgroup for the job store. Sampled observations do not establish strict aggregate RAM or disk quotas.

Fault injection interrupted publication before database commit and reconciliation after the quarantine rename, exercising real SQLite rollback and local directory moves. Repeated reconciliation kept committed valid evidence readable, quarantined orphan and corrupt files, and left unconfirmed processes fenced. Invalid JSON, artifact tampering, symlinks, traversal, and oversized exports were rejected. The approved ELF campaign separately exercised a real whole-job timeout and an injected publication rename failure.

## Final audit findings

- Process termination now rechecks live ancestry with PID start times before every pidfd signal. A simulated PID-reuse case verified that an unrelated process would be skipped. Real descendants retaining stdout were killed and reaped at the shared deadline. An injected cleanup-confirmation failure left the marker in place, and the SQLite test confirmed that a subsequent job could not claim the occupied slot.
- Publication now checks the deadline after the terminal UPDATE while rollback is still available. A clock injected during the real SQLite update forced a rollback and left the renamed bundle unavailable. Reconciliation quarantined it after TIMEOUT.
- The result reader now bounds name enumeration to the fixed artifact set and checks the manifest's elapsed time against the job's effective deadline. The audit rejected missing bundles or manifests, unexpected files, hard-linked or modified artifacts and an invalid feature payload digest with matching outer file hashes.
- A separate claimant process was killed immediately after its claim. The recovery transaction revoked the old token, recorded a terminal failure and allowed a fresh retry. Staging write, post-rename, post-commit and reconciliation interruptions used fault injection. The post-commit probe reopened the store and verified the committed result after reconciliation. The live ELF verification separately repeated an actual deadline and an injected filesystem rename failure. A direct Linux rename collision check preserved the earlier directory inode and contents.
- The final version verified the version 1 schema, foreign keys, DELETE journal, FULL synchronization and 250 ms busy timeout from two independently opened connections.

## Approved ELF workflow

Executed `python -m scripts.verify_job_store --ghidra-home <locked-ghidra-home> --java-home <locked-java-home>`. The recorder observed QUEUED and RUNNING through the index and retrieved each terminal PARTIAL bundle after verifying the snapshot SHA-256, size and inode and checking SQLite foreign keys. All four feature payload hashes also matched the independently recorded final Part 11 hashes. Times are observed claim-to-terminal durations. Sizes include the result manifest. These measurements are a development check. Part 14 still owns profiling and CI scheduling.

| Fixture | Claim to terminal | Input bytes | Published bytes |
| --- | ---: | ---: | ---: |
| score-elf-o0 | 16.418 s | 17,200 | 251,212 |
| score-elf-o2 | 15.018 s | 17,552 | 212,125 |
| score-elf-stripped | 14.089 s | 14,384 | 225,569 |
| call-graph-elf-control | 15.413 s | 17,248 | 258,330 |

### score-elf-o0

- Run UUID: `accf0a11-9808-4f0d-9313-bdcb409e945f`.
- Binary identity: `sha256:f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63`.
- `analysis.json` (221,342 bytes) SHA-256: `13fdb46f43cede53dc518831636699422f4f14be9edd3996eb917d95a003eabc`.
- `function-features.json` (29,351 bytes) SHA-256: `42944a970bba1495b8f628dcccc9d1d808a3533beee83932c8b989fd4fed5241`.
- `manifest.json` (519 bytes) SHA-256: `7fa37f27a8671397ec30f2d3c58899cf157fcbf086a6ad2d2365b07b04548b0e`.
- Feature payload SHA-256: `38acf1b2bd2635d538c9e6ded5123519e8a8f1abe20504897bfeeb382020058d`.

### score-elf-o2

- Run UUID: `93c2222e-16cf-439c-981a-bf3c4ccef132`.
- Binary identity: `sha256:70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf`.
- `analysis.json` (181,913 bytes) SHA-256: `3143450aa14e5784d5f4db54437c36c9858a0a62fc448fb0c5475ed77f9f7d56`.
- `function-features.json` (29,693 bytes) SHA-256: `efa8ac8fe6afce3d35237844ff44c9acddd8ecee031b6659583eaf5fa33516a6`.
- `manifest.json` (519 bytes) SHA-256: `034684b7083306a2e6b0cddb99c6785bf87040f283b1e213c505fa520a31d41e`.
- Feature payload SHA-256: `2515381ad56c4c0afcf9e129605805829023481fa11f4320c8fc8e26a476ee8a`.

### score-elf-stripped

- Run UUID: `42f1fdf7-96b0-4dc6-9752-8709224f8f4e`.
- Binary identity: `sha256:227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936`.
- `analysis.json` (196,866 bytes) SHA-256: `164aec2506ab6564f5a27463a66e2301e7fdea3ff40f3a1b6c13c3910e469425`.
- `function-features.json` (28,184 bytes) SHA-256: `66eb768b71482ab3af4d21fe4647a9ce1f545a364e0f23ec87105df59fb10d97`.
- `manifest.json` (519 bytes) SHA-256: `e971d4e9edde9c89c1baf15bcf4745b89be3fa1c4d012a7eb85334d9381093fd`.
- Feature payload SHA-256: `03d03736d6f35495eae0f7d654b72f22ed86e71bf8a59c65b763583204ee1a47`.

### call-graph-elf-control

- Run UUID: `085a6fd1-69d3-4b51-b1d7-e83aa364722d`.
- Binary identity: `sha256:fbf3bb790fddf3d72c25025402a5116c1e17e440e1d4c2b4f124fc3cd52b35e6`.
- `analysis.json` (228,409 bytes) SHA-256: `d7f9d6ae830f9eb0f649521566e76b4d9b3de43cfa5e0ccbf425b61fc10647b2`.
- `function-features.json` (29,402 bytes) SHA-256: `6d42c720b0775b3d939babd2950f33e04749204c2a36963c859a42ddd57357b7`.
- `manifest.json` (519 bytes) SHA-256: `91ce1428e04fd4b40f036dc6f6759db5d7766f5acd43ecb5b358a4cf93b7e644`.
- Feature payload SHA-256: `9c33aa6e7e99b3ff905c84d99ebbcd3a8473cd350a3f5d1303ceec3b5a2c2524`.

The one-second live deadline produced `TIMEOUT / JOB_TIMEOUT` for `12faba04-871c-48b5-ae21-c883f5b52b46`. An injected rename failure produced `FAILED / PUBLICATION_FAILED` for `45b0e4d5-ae78-4527-b3bf-4978473c5797`. Both readers refused results. Maintenance retained one orphan staging bundle in quarantine and found no unconfirmed cleanup. The retry used new UUID `8e112711-ef79-40dc-b86f-87b4c8dc7b3c`, retained the original O0 attempt as `retry_of`, and matched its feature payload digest `38acf1b2bd2635d538c9e6ded5123519e8a8f1abe20504897bfeeb382020058d`.

## Regression commands and scope

- `python -m unittest discover -s tests/contracts -v` ran the inherited baseline of 250 tests and later the combined set of 274 unique tests. The final audit passed 283 unique tests serially, including nine additional audit tests. The preceding 282-test run, 32-test focused run and stand-alone post-commit probe were repeated coverage. Repetitions do not increase the unique count.
- `ruff check .`, `python scripts/check_toolchain.py --python <locked-python>` and the Git whitespace check passed. Both evidence schemas passed offline Draft 2020-12 schema validation. The SQLite integrity and foreign-key checks passed for the score and control evidence indexes.
- CMake and CTest passed both native checks in Debug, Release, and Debug with ASan/UBSan. The sanitizer result covers C++ only.
- `python scripts/fixture.py verify`, the recorded fixture hash check and the recorded source and fixture inode comparisons passed.
- The approved GNU reference comparisons used `python -m scripts.verify_elf_metadata`, `python -m scripts.verify_static_features` and `python -m scripts.verify_disassembly`. Each checked all three approved score ELF inputs.
- Standalone Ghidra and CFG runs each verified the three score ELF fixtures with the v1 and v2 exporters. The v3 call-graph and feature-export verifiers each completed on the four approved ELF inputs. The independent feature verifier reproduced all four job-store payload digests and repeated the O0 digest under a distinct run UUID. These commands were `python -m scripts.verify_ghidra`, `python -m scripts.verify_cfg`, `python -m scripts.verify_call_graph`, and `python -m scripts.verify_function_features`, each with the locked Ghidra and Java home arguments.

## Remaining runtime validation

A06, A09, A12, A16, A17 and A35 remain BLOCKED. A61–A75 remain NOT RUN. Real PE end-to-end inputs, Windows filesystem behavior and the isolated Ubuntu runtime retain their earlier closure requirements. The existing Part 10 contention observation remains recorded for Part 14 CI verification. Part 13 requires review and approval of this local job store and should consume only the checked index and result reader. Public CLI, API and HTML functionality belong to that later part.
