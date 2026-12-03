# Part 11 development record

Part 11 starts from the merged PR #10 on private repository main, commit `f306978c8f70fcdbec18833135db0b33f5c4d016`. The local feature branch is `feature/features`. Work follows booklet v0.1 pages 28–29 and Appendix B. The scope is the deterministic feature and static consumer contract.

## Source and measurement checks

The exporter binds the Part 10 analysis to its approved snapshot, run ID, configuration hash and supported engine versions. Independent ELF or PE layout checks validate file backing. The projection checks the earlier instruction tuples, exact snapshot bytes, non-overlapping ownership, CFG nodes and endpoints, and the call-to-xref links. Each metric records its own coverage and provenance. The exporter reuses the prior analyses and leaves the existing analysis schema and Part 06 static-feature fields intact.

| ELF artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| score-elf-o0 | 17,200 | `f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63` |
| score-elf-o2 | 17,552 | `70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf` |
| score-elf-stripped | 14,384 | `227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936` |
| call-graph-elf-control | 17,248 | `fbf3bb790fddf3d72c25025402a5116c1e17e440e1d4c2b4f124fc3cd52b35e6` |

The control retained the approved Part 10 C source and used GCC 14.2.0 with the original O0/debug/sibling-call flags and normalized debug root. GNU readelf independently verified all four observed build IDs. O0 and stripped share the same observed build ID while their approved byte hashes differ. Each verifier rechecked the snapshot digest, size and inode after processing.

| ELF artifact | Functions | GNU-matched instructions | Instruction complete / partial / unknown | CFG complete / partial / unknown | Calls complete / partial / unknown |
| --- | ---: | ---: | ---: | ---: | ---: |
| O0 | 11 | 37 | 3 / 0 / 8 | 6 / 5 / 0 | 3 / 3 / 5 |
| O2 | 11 | 13 | 3 / 0 / 8 | 6 / 5 / 0 | 3 / 3 / 5 |
| Stripped | 11 | 0 | 0 / 0 / 11 | 6 / 5 / 0 | 0 / 4 / 7 |
| Control | 11 | 48 | 3 / 0 / 8 | 6 / 5 / 0 | 3 / 3 / 5 |

| Function candidate | Entry | Instructions | CFG nodes / internal pairs | Direct / indirect / unresolved call sites |
| --- | --- | ---: | ---: | ---: |
| O0 classify | `0x1129` | 14 | 6 / 7 | 0 / 0 / 0 |
| O0 sum_small | `0x1151` | 13 | 4 / 4 | 0 / 0 / 0 |
| O0 main | `0x117a` | 10 | 1 / 0 | 2 / 0 / 0 |
| O2 classify | `0x1140` | 9 | 3 / 2 | 0 / 0 / 0 |
| O2 sum_small | `0x1160` | 2 | 1 / 0 | 0 / 0 / 0 |
| O2 main | `0x1040` | 2 | 1 / 0 | 0 / 0 / 0 |
| Control accumulate | `0x1129` | 16 | 4 / 4 | 1 / 0 / 0 |
| Control invoke | `0x1156` | 11 | 1 / 0 | 0 / 1 / 1 |
| Control main | `0x1172` | 21 | 1 / 0 | 3 / 0 / 0 |

For example, O0 `classify` measured `cmp:2, jle:1, jmp:2, jns:1, mov:5, pop:1, push:1, ret:1`. GNU objdump verified the selected instruction address, byte, length and mnemonic tuples. The O2 topology and histograms describe the measured optimized artifact. Stripped candidates retained their normalized addresses and unknown instruction measurements. Scope-specific unknowns remain distinct from verified zeros.

## Verification

- The baseline passed 229 inherited tests. The final serial campaign passed 246 tests, including 17 new producer and consumer contract tests. The Part 10 parallel CPU-contention observation and Part 14 follow-up remain documented.
- Native Debug, Release and ASan/UBSan each passed 2/2 CTests. Sanitizer coverage applies to C++. Ruff, offline dependency lock and installed environment consistency checks passed.
- A live reduced budget of five instructions, two blocks and twelve edges retained five instructions and one verified CFG node. The export contained two partial and nine unknown function records. Consumer tests also reject byte and cumulative measurement overflows.
- The approved Part 02 manifest, earlier ELF metadata, static features and Capstone regressions passed. The Part 11 verifier ran actual Ghidra v3 on the four approved artifacts. Earlier Python contracts cover synthetic PE.
- Both consumer entry points validated the four real contracts. Compatibility tests covered v1 minor and patch versions, different major rejection, PE RVA, invalid references, unknown build and runtime addresses, and collection and byte limits.
- Input list permutation produced identical canonical bytes within each run. A second genuine O0 analysis produced the same payload digest with a different run ID. The measured O0 payload SHA-256 was `67d41c8ea29311a40bf530bce9289e0f9b2d52852ad744de3126cd1dad531be1` in both runs.
- The local changes contain source, schema and documentation. Generated reports, snapshots, fixtures, build logs and Ghidra projects stay outside Git.

A51–A55 are PASS. A06, A09, A12, A16, A17 and A35 remain BLOCKED. A56–A75 remain NOT RUN. Real PE and isolated Ubuntu verification are deferred. [Acceptance matrix](../acceptance.md) · [Feature contract](../contracts/function-features-v1.md) · [Part 12 prerequisites](../deferred-runtime-validation.md#part-11-local-observations-and-part-12-prerequisites)

## Final delivery audit

The audit added explicit normalized instruction coverage spans. A complete instruction measurement requires that the union of covered bytes equal the verified function body. The consumer checks numeric instruction limits against that coverage and rejects a partial body presented as complete. Complete call measurements also require call-site reconciliation against the Capstone instructions. An omitted call observation leaves the call measurement partial or unknown, depending on the retained observations. CFG block entries must be unique addresses inside their block. Consumers validate executable mapping coverage and recalculate the legacy binary-scoped identity using its core function ID.

The four focused audit regressions cover false complete coverage, a missing observed call site, a forged legacy identity or non-executable mapping, and an out-of-block CFG entry. The audited baseline passed 246 Python tests. The final serial suite passed 250 unique tests. The documented Part 10 concurrent ELF worker timeout and Part 14 scheduling follow-up remain in place. No deadlines or prior assertions changed.

The final verifier recomputed the four fixture results from approved bytes, used GNU objdump for instruction tuples and the control callback, and independently checked GNU build IDs. O0 and stripped both yielded GNU build ID `948cea2431e4bce48a26a11bd2f37c28534ca5a8` with different approved byte hashes. The call site at `0x116e` in the control retains its unresolved target. Both readers received the final validated exports. The live reduced configuration retained five instructions, one verified CFG node and two shared edge/reference records. It emitted two partial and nine unknown function summaries. Two independent actual O0 analyses produced identical payloads and digests with different run IDs. Permuted lists produced the same canonical export within each run.

Final payload SHA-256 values independently recomputed from the four canonical exports.

| Approved ELF | Payload SHA-256 |
| --- | --- |
| score-elf-o0 | `38acf1b2bd2635d538c9e6ded5123519e8a8f1abe20504897bfeeb382020058d` |
| score-elf-o2 | `2515381ad56c4c0afcf9e129605805829023481fa11f4320c8fc8e26a476ee8a` |
| score-elf-stripped | `03d03736d6f35495eae0f7d654b72f22ed86e71bf8a59c65b763583204ee1a47` |
| call-graph-elf-control | `9c33aa6e7e99b3ff905c84d99ebbcd3a8473cd350a3f5d1303ceec3b5a2c2524` |
