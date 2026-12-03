# Part 10 development record

Part 10 was implemented locally on `feature/call-graph` from `main` at `86028f2a8ea434c56de939c5ad6427dc5b5bda4c`. GitHub reported a private repository, default branch `main`, and merged PR #9. The initial worktree and index were clean. This implementation follows pages 26–27 and Appendix B of the technical booklet v0.1.

## Export and security

The fixed Ghidra 12.2 Java exporter compiled against the installed API with Temurin JDK 25.0.5.1+2. Version 3 adds selected instructions' ReferenceManager observations to the same functions and CFG stream. Version 1 and version 2 remain standalone modes. NetworkX 3.7 receives only checked internal function endpoints. Capstone distribution 5.0.9 and LIEF 0.17.6 remain pinned.

Ghidra evidence showed that some thunk jumps carry an inferred call flow type. The exporter preserves those raw types and classifies the instructions as jump xrefs. Internal direct calls require an observed call, matching x86-64 relative bytes, and an exact verified entry. Approved bytes and independently preflighted executable mappings validate the source site. The same identity and mapping rules keep external, indirect and unresolved observations separate. The graph renderer returns escaped structured data and emits a summary above 200 function nodes.

The versioned footer counts CFG edges and selected references against a shared edge budget. The selected comparison and listing instruction counters share the configured instruction limit. Transport remains capped at 4 MiB and 64 KiB per record. The unchanged JSON schema carries core calls and xrefs, while `binarylab.call_graph` preserves scoped identities, original addresses, uncertainty and metrics. Coverage is static and overall analysis is `PARTIAL`.

## Approved ELF results

The three Part 02 artifacts matched the existing approval manifest. The separate control used the SHA-256-allowlisted `fixtures/src/call_graph.c` source and GCC 14.2.0 with `-O0 -g -fno-optimize-sibling-calls` and debug-root normalization in a private temporary fixture workspace. The current control artifact and build provenance are recorded by the verifier. The source and binaries were inspected statically. Snapshot identities and file contents were reverified after each analysis.

| Fixture | Size | SHA-256 |
| --- | ---: | --- |
| score-elf-o0 | 17,200 | `f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63` |
| score-elf-o2 | 17,552 | `70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf` |
| score-elf-stripped | 14,384 | `227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936` |
| call-graph-elf-control | 17,248 | `fbf3bb790fddf3d72c25025402a5116c1e17e440e1d4c2b4f124fc3cd52b35e6` |

| Fixture | Calls / internal / external / unresolved | Indirect | Internal pairs / self-edges | Xrefs call / jump / data / unknown |
| --- | ---: | ---: | ---: | ---: |
| score-elf-o0 | 6 / 4 / 0 / 2 | 2 | 4 / 0 | 6 / 17 / 27 / 1 |
| score-elf-o2 | 4 / 2 / 0 / 2 | 2 | 2 / 0 | 4 / 12 / 17 / 1 |
| score-elf-stripped | 6 / 4 / 0 / 2 | 2 | 4 / 0 | 6 / 17 / 27 / 1 |
| call-graph-elf-control | 9 / 6 / 0 / 3 | 3 | 5 / 1 | 9 / 13 / 33 / 1 |

Each run observed 11 normalized functions, five external function observations and five unresolved function candidates. There were zero external call sites with explicit external reference evidence. The engine's unresolved RAM candidates did not justify assigning external call targets. Synthetic cases verified external symbol and library retention. All actual calls had distinct site IDs and the raw exports contained no exact reference duplicates.

GNU nm independently verified the O0 target entries. GNU objdump verified `main` calls at `0x117e → 0x1151` (`sum_small`) and `0x1185 → 0x1129` (`classify`). Neither source relationship appeared as a direct O2 call from `main` in the measured build. Exact compiler transformations are outside this observation. The stripped fixture retained analysis-derived identities without source attribution.

The compiler-generated control verified `accumulate` recursion at `0x114a → 0x1129` and two separate calls from `main` to the same function at `0x1180` and `0x118d`. The `invoke` callback had an indirect call with a null target and callee. Synthetic tests exercised duplicate transport rows, distinct references at one site and site/function IDs across binaries.

## Verification

- The initial 210 Python contracts passed. The final serial suite passed 226 Python contracts, including 16 additions. A parallel run hit an inherited ELF worker deadline, and the complete serial repeat passed with the same production limits and test assertions. The tests cover call resolution, target and caller integrity, evidence ordering and budgets, rendering, and mocked failure publication paths.
- Native Debug, Release and ASan/UBSan each passed two CTests. Sanitizer coverage applies to C++.
- Ruff, offline dependency lock and environment consistency checks, the approved manifest, and earlier ELF metadata, static-feature and Capstone regressions passed. Earlier Python tests cover synthetic PE.
- Genuine Ghidra version 1, 2 and 3 runs checked the approved ELF artifacts. The Part 10 verifier separately checked the real compiled recursion control and its GNU reference outputs. Live shared edge-limit runs finalized with zero records at limit zero and with seven CFG edges plus five references at limit twelve. Both reports were partial and had valid references.
- Git whitespace and the text-only proposed file review passed. Approved fixture source and binary hashes were preserved. Tool archives, temporary projects, snapshots and raw logs remained outside the proposed changes.

A46–A50 are PASS. A06, A09, A12, A16, A17 and A35 remain BLOCKED. A51–A75 remain NOT RUN. Real compiler-generated PE and isolated Ubuntu verification remain deferred. [Acceptance record](../acceptance.md) · [Call graph runbook](../runbooks/call-graph.md) · [Part 11 prerequisites](../deferred-runtime-validation.md#part-10-local-observations-and-part-11-prerequisites)

## Final delivery audit

The audit added three focused cases for complete x86-64 indirect-call encodings, overlapping instruction records, and contradictory missing-target and concrete call references at the same site. The parent validator rejects these conflicts before building relationships. GNU objdump independently confirms the compiled `invoke` indirect instruction site at `0x116e`. The verifier compares that site with the unresolved Ghidra call, including its null target and callee.

The control fixture uses the same allowlisted source SHA-256 `84446eb4e6271aec8c655231ab4c7473f51781c235f52c3935bfb16629474722`. The audit added `-fdebug-prefix-map=<build-root>=.` alongside the original flags. This removes temporary build paths from DWARF and made the educational binary repeatable with the measured compiler. Two additional builds in distinct private roots produced the same size and SHA-256 as the analyzed artifact. Authorization, compiler identity, source hash, flags, binary hash and size were verified through the isolated manifest and private build log.

The supported final serial run passed 229 tests, including all 226 pre-audit tests and three new tests. Genuine v1 and v2 compatibility runs and v3 extraction confirm stable function and CFG evidence. The audit independently checks all four schema-valid reports for ownership, identities, metrics and xref relationships. A live reduced budget produces a finalized partial report with seven CFG edges and five reference rows at limit twelve. The zero limit yields no edge or reference rows. A one-second live Ghidra deadline returned `GHIDRA_WORKER_TIMEOUT`, returned no evidence, removed the private workspace and preserved the reverified snapshot.

### Parallel timeout investigation

The failing inherited test is `test_worker_failure_and_smaller_output_limit`. It sets `job_seconds = 3` and `report_bytes = 4096` for each of two subcases. The genuine ELF metadata worker runs before the feature-worker crash or output-cap probe. Transport applies the configured three seconds as a wall-clock deadline to that ELF subprocess. The execution environment allowed three affinity CPUs, a cgroup quota equivalent to two CPUs and an 8 GiB memory limit.

The affected test passed six isolated invocations, with total times of 1.25–1.48 seconds per invocation. While four independent headless verification jobs ran, eleven of twelve invocations passed. The fifth returned `ELF_WORKER_TIMEOUT` in both subcases before their feature-worker assertions. Elapsed invocation time under load ranged from 3.44 to 7.52 seconds. The cgroup counted 1,595 additional throttled periods and zero OOM kills during the parallel campaign. All four headless verification jobs completed.

The reproduced timeout correlates with shared CPU pressure and worker startup scheduling. The exact scheduling delay in each failed ELF subprocess remains unmeasured. This leaves a reproducibility risk for oversubscribed runners. The production configuration retains `workers = 1`. The audit preserves deadlines, assertions and supported serial verification. Part 14 CI should rerun the workload on its runner profiles and measure deadline stability before enabling concurrent test scheduling. [Deferred verification](../deferred-runtime-validation.md#part-14-ci-follow-up-for-inherited-elf-deadlines)
