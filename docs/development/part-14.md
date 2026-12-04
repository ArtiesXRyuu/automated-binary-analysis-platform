# Part 14 · Quality engineering, benchmarks and CI

## Scope and environment

The private repository's quality branch starts at `207129355310b3def136c608b180f68fb37760b9`, the merge of PR #13 into main. The implementation follows technical booklet v0.1, pages 34–35 and Appendix B. The inherited 295 tests and score and call-graph sources and identities are preserved.

The local campaign runs Debian 13 x86-64 on overlayfs, Linux 6.18.64 and an AMD EPYC 9V74. CPU affinity exposed three CPUs under a two-CPU cgroup quota and an 8 GiB memory limit. The engine set is CPython 3.12.14, SQLite 3.53.1, GCC 14.2.0, GNU binutils 2.44, Ghidra 12.2, Temurin 25.0.5.1+2 LTS, Capstone 5.0.9, LIEF 0.17.6 and NetworkX 3.7. These are development observations. Existing isolated Ubuntu and Windows validation are tracked separately.

## Audit and corrections

- The benchmark adds sampled descendant RSS to the existing guardian through an optional inherited descriptor. Observation failure leaves the existing job state and evidence contract intact.
- The locked initial PyPI advisory query found PYSEC-2026-3447 and GHSA-xmj3-9gf7-h52w for setuptools 80.9.0. Updated only the build backend to setuptools 84.1.0, the minimum version covering both reported fixes. Verified its wheel against PyPI and the resolved lock, then rebuilt the project with the backend.
- The refreshed PyPI scan checked 65 direct or transitive locked distributions with no skipped packages and zero advisory matches. The installed license inventory resolved all 65 to identifiers allowed for this development use. Exact wheel digests, publisher URLs and licenses for coverage 7.10.7, pip-audit 2.9.0 and detect-secrets 1.5.0 are in the toolchain lock. Secret scanning distinguishes unchanged public artifact hashes from unexpected findings.
- The inherited HTTPX TestClient deprecation remains a test-only compatibility issue. The locked FastAPI TestClient exercised the API successfully. This audit provided no justification for changing that transport dependency.
- The two-CPU Part 10 contention finding and the production limits remain unchanged. The complete regression suite is serial. A separate local campaign performs the heavyweight Ghidra work, and the hosted workflow exercises the supported GNU, LIEF and Capstone paths.

## Evidence locations

Generated binaries, manifests, databases, runtime reports, raw scan outputs and Ghidra projects stay under the ignored workspace. The persisted checkpoint is validated by `schemas/benchmark-v1.json`. The test and coverage summary is validated by `schemas/quality-v1.json`. Both are emitted with sorted JSON keys. The [benchmark protocol](../runbooks/benchmark.md) defines the matrix, independent function and CFG universe, strip verification and the cold and warm sequence. The [CI runbook](../runbooks/quality-ci.md) documents gates, dependencies and pins.

## Final local measures

Serial Python executed 303 unique tests, including the 295 inherited tests, with 0 failures, 0 errors and 0 skips. Coverage.py measured 87.86% of lines and 78.83% of branches. The scope includes all production Python and supported instrumented Python child processes. Abrupt SIGKILL and target-free Python -S probes can end without coverage data.

All three native configurations passed both CTests. The additional GCC gcov pass is reported separately below. Ghidra Java executed in the benchmark and has no instrumented Java coverage measurement. The independent GNU reference comparisons for the existing score fixtures completed.

## Build matrix and identities

| Program | GCC O0 | GCC O2 | Stripped O0 | MSVC Od | MSVC O2 |
| --- | --- | --- | --- | --- | --- |
| arithmetic | PASS | PASS | PASS | BLOCKED | BLOCKED |
| branch | PASS | PASS | PASS | BLOCKED | BLOCKED |
| loop | PASS | PASS | PASS | BLOCKED | BLOCKED |
| direct | PASS | PASS | PASS | BLOCKED | BLOCKED |
| recursion | PASS | PASS | PASS | BLOCKED | BLOCKED |

PASS means compiled and independently checked. The ten MSVC builds have no artifacts or attempted jobs. No supported ELF runs were left unexecuted.

| Verified ELF build | Binary SHA-256 | Input bytes |
| --- | --- | ---: |
| arithmetic-elf-o0 | `fb194fe9cffe24b4b892b6454c7c90fba01ebc81126969987c59fe0b6c5ffc86` | 15,560 |
| arithmetic-elf-o2 | `14f7d64c9c285f8c0111c5706e4365d395add92f42862fcb06236e52ccfedf71` | 15,560 |
| arithmetic-elf-stripped | `c05df076c969d09c2ae9c614a5335cbf96d963ba40b8c0149f171b0211d48161` | 14,168 |
| branch-elf-o0 | `ed92053df2b3e4142c42eead75edcfef46740757cdc12af85524602b758ecddf` | 15,552 |
| branch-elf-o2 | `ad43c56db0b4efa4a1a731989a313c9c41b4a6fc20679609993b13a708efc320` | 15,552 |
| branch-elf-stripped | `9fba8ae981e38adc1c8d622206cfa3ce8f70bf195f86cfaed15898e078499886` | 14,168 |
| loop-elf-o0 | `941de56c5b4535e27e5b6177de986a6c6642f7d8d3788ddc7c3cdd532cad5b1b` | 15,544 |
| loop-elf-o2 | `4484c84beb6ff6815bdcc0c1926708592d256ed59137bcb4211cbbf73b534aa9` | 15,544 |
| loop-elf-stripped | `88508879a14afdac80d870b1e31292757a61cb2235f47fbd738fc9befaba406f` | 14,168 |
| direct-elf-o0 | `0f53d34ae4b455396a5fabcd9673b3b1afc3384ec05cc9b05f04ddefa3e8c5b8` | 15,592 |
| direct-elf-o2 | `dcaaba87fe884a81d83efa94ace56995061dd59a8447d6a9f7928f1419bd16b3` | 15,592 |
| direct-elf-stripped | `00c054d419872d128574ebec02023c8444d65de0adbfec964c69b8db0ffe2fe1` | 14,168 |
| recursion-elf-o0 | `98afff3d351f2b1b30503c817e69aa9717c81449f3ba474d748c519a16ad440a` | 15,560 |
| recursion-elf-o2 | `d3d17baeb32dbe379b90259fe949269624c4064fdc3e8c9f85c796a93e919441` | 15,560 |
| recursion-elf-stripped | `39d85df2235d0e686462a3b611fde53e4b9aebcfdceee960c7e0774e0cf8017f` | 14,168 |

## Function and CFG accuracy

The first verified attempt of each built variant contributes to the micro aggregate. Subsequent repeats use fresh UUIDs and repeated payloads. The GNU branch and loop references were independently checked against their static O0 instruction sequences and transferred to the matching stripped layout. This is a matrix-specific binary-level comparison.

| ELF | TP | FP | FN | Precision | Recall | F1 | Uncertain | Outside |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| arithmetic-elf-o0 | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 4 | 2 |
| arithmetic-elf-o2 | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 4 | 2 |
| arithmetic-elf-stripped | 3 | 0 | 1 | 1.0000 | 0.7500 | 0.8571 | 4 | 2 |
| branch-elf-o0 | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 4 | 2 |
| branch-elf-o2 | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 4 | 2 |
| branch-elf-stripped | 3 | 0 | 1 | 1.0000 | 0.7500 | 0.8571 | 4 | 2 |
| loop-elf-o0 | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 4 | 2 |
| loop-elf-o2 | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 4 | 2 |
| loop-elf-stripped | 3 | 0 | 1 | 1.0000 | 0.7500 | 0.8571 | 4 | 2 |
| direct-elf-o0 | 5 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 4 | 2 |
| direct-elf-o2 | 5 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 4 | 2 |
| direct-elf-stripped | 4 | 0 | 1 | 1.0000 | 0.8000 | 0.8889 | 4 | 2 |
| recursion-elf-o0 | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 4 | 2 |
| recursion-elf-o2 | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 4 | 2 |
| recursion-elf-stripped | 3 | 0 | 1 | 1.0000 | 0.7500 | 0.8571 | 4 | 2 |
| Micro aggregate | 58 | 0 | 5 | 1.0000 | 0.9206 | 0.9587 | — | — |

| Independent CFG | Evidence | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| branch-elf-o0 | COMPLETE | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| branch-elf-stripped | COMPLETE | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| loop-elf-o0 | COMPLETE | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| loop-elf-stripped | COMPLETE | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Micro aggregate | — | 16 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |

## Performance

Recorded 15 cold and 45 warm runs. Job states: PARTIAL 60. The all-build warm median was 13.985 s and maximum wall time 17.438 s. Maximum sampled process-tree RSS was 601.87 MiB. Observed timeout rate was 0.00%. Effective configuration SHA-256 was `eb260269811ede708d3b56eb941e5f16604c828e0f6c37c5b2d39bf51709989a`.

| ELF | Cold s | Warm s (three) | Median warm s | Max s | Peak sampled MiB | First output bytes |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| arithmetic-elf-o0 | 17.438 | 14.217, 14.432, 17.138 | 14.432 | 17.438 | 512.62 | 166,456 |
| arithmetic-elf-o2 | 14.557 | 13.985, 13.827, 13.604 | 13.827 | 14.557 | 561.87 | 159,125 |
| arithmetic-elf-stripped | 14.283 | 13.085, 13.893, 13.530 | 13.530 | 14.283 | 477.25 | 159,622 |
| branch-elf-o0 | 13.497 | 13.627, 13.741, 14.255 | 13.741 | 14.255 | 508.96 | 175,625 |
| branch-elf-o2 | 13.764 | 13.827, 16.218, 14.311 | 14.311 | 16.218 | 510.05 | 159,103 |
| branch-elf-stripped | 13.920 | 14.090, 12.989, 14.706 | 14.090 | 14.706 | 508.06 | 168,809 |
| loop-elf-o0 | 15.411 | 14.047, 15.608, 14.627 | 14.627 | 15.608 | 530.53 | 181,172 |
| loop-elf-o2 | 14.232 | 14.187, 14.017, 13.484 | 14.017 | 14.232 | 504.38 | 174,388 |
| loop-elf-stripped | 12.786 | 13.699, 16.889, 14.416 | 14.416 | 16.889 | 567.16 | 174,363 |
| direct-elf-o0 | 13.721 | 13.513, 13.875, 13.869 | 13.869 | 13.875 | 479.91 | 181,213 |
| direct-elf-o2 | 14.630 | 13.722, 13.312, 13.641 | 13.641 | 14.630 | 484.04 | 169,449 |
| direct-elf-stripped | 13.027 | 13.962, 14.383, 12.611 | 13.962 | 14.383 | 556.74 | 174,389 |
| recursion-elf-o0 | 14.281 | 15.075, 14.128, 14.217 | 14.217 | 15.075 | 469.26 | 178,804 |
| recursion-elf-o2 | 14.131 | 14.222, 14.459, 14.684 | 14.459 | 14.684 | 572.23 | 166,710 |
| recursion-elf-stripped | 13.732 | 13.706, 13.032, 13.543 | 13.543 | 13.732 | 601.87 | 171,975 |

## Python coverage by production module

| Module | Lines | Branches |
| --- | ---: | ---: |
| `src/binarylab/_function_feature_evidence.py` | 96.51% | 83.33% |
| `src/binarylab/_job_evidence.py` | 91.11% | 76.19% |
| `src/binarylab/_job_guardian.py` | 81.48% | 79.76% |
| `src/binarylab/_job_schema.py` | 100.00% | — |
| `src/binarylab/_job_types.py` | 95.83% | 100.00% |
| `src/binarylab/_job_worker.py` | 81.36% | 12.50% |
| `src/binarylab/_job_workspace.py` | 88.89% | 50.00% |
| `src/binarylab/_posix.py` | 88.17% | 80.77% |
| `src/binarylab/_resources.py` | 87.50% | 50.00% |
| `src/binarylab/adapters/_disassembly_worker.py` | 38.57% | 22.22% |
| `src/binarylab/adapters/_feature_worker.py` | 56.35% | 45.65% |
| `src/binarylab/adapters/_pe_worker.py` | 55.56% | 28.57% |
| `src/binarylab/adapters/_span.py` | 100.00% | — |
| `src/binarylab/adapters/_transport.py` | 88.79% | 85.71% |
| `src/binarylab/adapters/cfg_evidence.py` | 97.56% | 90.91% |
| `src/binarylab/adapters/elf.py` | 89.92% | 85.71% |
| `src/binarylab/adapters/elf_layout.py` | 96.20% | 88.54% |
| `src/binarylab/adapters/ghidra_evidence.py` | 96.62% | 88.71% |
| `src/binarylab/adapters/ghidra_process.py` | 62.57% | 46.30% |
| `src/binarylab/adapters/pe.py` | 88.76% | 77.78% |
| `src/binarylab/adapters/pe_layout.py` | 93.37% | 88.64% |
| `src/binarylab/call_graph.py` | 98.25% | 96.88% |
| `src/binarylab/cfg.py` | 97.33% | 95.45% |
| `src/binarylab/cli.py` | 79.43% | 68.33% |
| `src/binarylab/config.py` | 100.00% | 100.00% |
| `src/binarylab/disassembly.py` | 89.72% | 82.05% |
| `src/binarylab/entry_point.py` | 0.00% | — |
| `src/binarylab/errors.py` | 100.00% | — |
| `src/binarylab/evidence.py` | 100.00% | — |
| `src/binarylab/features.py` | 90.95% | 80.85% |
| `src/binarylab/function_features.py` | 97.18% | 79.55% |
| `src/binarylab/ghidra.py` | 74.67% | 71.43% |
| `src/binarylab/ingest.py` | 94.70% | 87.50% |
| `src/binarylab/job_store.py` | 94.31% | 83.33% |
| `src/binarylab/job_worker.py` | 17.65% | 0.00% |
| `src/binarylab/local_api.py` | 92.94% | 75.00% |
| `src/binarylab/manifest.py` | 94.90% | 88.89% |
| `src/binarylab/reporting.py` | 99.15% | 96.43% |

Review the quality summary's module-level missing branch arcs before treating this aggregate as security coverage.

The GCC 14.2 gcov instrumentation measured 86.00% of reader.cpp lines and 60.71% of its branch destinations taken at least once. The inline span header measured 65.62% line and 41.67% branch-destination coverage. The compiler-only C++ contract has no executable statements. Ghidra Java has runtime observations and no separately provisioned instrumentation.

The aggregate leaves security-sensitive gaps. The instrumented serial suite did not execute controller branches in `job_worker.py`. The 60 production-orchestrated benchmark jobs performed separate runtime verification without coverage instrumentation. Some PID discovery failures, descriptor and short-read failure paths, result integrity bounds and HTML API failure handling remain uncovered. The machine-readable quality report lists exact missing arcs. Retain these distinctions during future review.

The refreshed advisory query began at 2026-12-04 01:16 UTC. Both retained Ghidra and JDK archives matched the publisher SHA-256 digests in the toolchain lock. The earlier score manifest, source identity and all three binary hashes remained unchanged.

## Deferred requirements

A06, A09, A12, A16, A17 and A35 remain BLOCKED. A71–A75 remain NOT RUN. The documented matrix accounts for ten blocked Windows builds. Independent verification of actual PE files and the original isolated runtime procedures remain required. Part 15 requires approval of this evidence and the existing release prerequisites.
