# Part 08 · Verified Ghidra headless analysis and function export

The private repository defaults to `main`. Part 07 PR #7 was merged at `875572978510118ca7abea5f0354a3e2ede67e7f`, the base of local `feature/ghidra`. The work follows the technical booklet v0.1 pages 22–23 and Appendix B.

The local Ghidra archive SHA-256 was `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67` and the Temurin archive SHA-256 was `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0`. Both matched the published and locally recorded hashes in the lock. Installed launcher scripts, launcher and Ghidra API JARs, and the installed Java executables and native JVM library matched the archived files. Ghidra reported 12.2. Java and javac reported 25.0.5.1, with Temurin runtime build 25.0.5.1+2-LTS. The environment used Capstone distribution 5.0.9 and LIEF 0.17.6. The reviewed exporter compiled against the installed Ghidra Java API and ran as its headless post-script.

The Linux launcher runs in a private job with a pinned read-only input copy. It uses the fixed ELF loader, reviewed exporter, explicit completion footer and independently corroborated executable mappings. The actual Java maximum heap was 805,306,368 bytes and available processors were two. The kernel capped address space at 4 GiB and individual files at 64 MiB. The 256 MiB aggregate project guard is sampled, and no dedicated job cgroup or filesystem project quota was provisioned. The test environment's existing cgroup exposed 8 GiB and two CPU equivalents. The output collector bounds processing time and stdout/stderr. [Invocation and resource contract](../runbooks/ghidra.md)

## Actual fixture evidence

Three approved compiler-generated ELF fixtures completed headless analysis and returned finalized exports. Each program reported `x86:LE:64:default`, compiler specification `gcc`, an ELF loader, and Ghidra image base `ram:0x100000`. The same translation of `0x100000` was independently derived for each fixture from its executable file mappings. That observed value is recorded per fixture. Function details retain all exported discontiguous body ranges. External and unresolved functions remain in the extension with separate labels. The normalized core contains file-backed function candidates.

| ELF fixture | Bytes | SHA-256 | Observed / normalized / external / unresolved | Ghidra–Capstone matched |
| --- | ---: | --- | --- | ---: |
| O0 | 17200 | `f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63` | 21 / 11 / 5 / 5 | 37 |
| O2 | 17552 | `70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf` | 21 / 11 / 5 / 5 | 13 |
| Stripped | 14384 | `227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936` | 21 / 11 / 5 / 5 | unavailable |

For each fixture, the 21 observations partition into 11 initialized executable file-backed candidates, five EXTERNAL records, and five internal thunks in the artificial non-file-backed EXTERNAL memory block in ram. The latter stay as unresolved raw observations. No file offsets or normalized function entries are assigned to those ten excluded records. Thunk is an independent flag. Two of the 11 normalized candidates are also thunks, so each fixture has seven flagged thunks in total.

GNU nm 2.44 and Ghidra agreed on the O0 link-time entries of `classify` at `0x1129`, `sum_small` at `0x1151`, and `main` at `0x117a`. The same names had observed O2 entries at `0x1140`, `0x1160`, and `0x1040`. Optimized body attribution remains uncertain. Ghidra exposed analysis-derived candidates in the stripped file without those source identities. Capstone range comparison remained unavailable for the stripped artifact.

The six selected O0 and O2 ranges yielded 50 matched instruction records. After the documented `setnz` and `setne` spelling normalization, the missing, extra and divergent counts were each zero. Each comparison used the same verified fixture digest and byte ranges as Capstone. Original inputs and snapshots passed final identity and digest verification. The ignored `workspace/ghidra-part08-delivery.json` and `workspace/part08-ghidra/` reports contain per-run IDs, program and normalized addresses, function-body ranges, duration and exit status.

## Verification and deferred evidence

The 168 inherited contracts passed before implementation. The final campaign passed 188 distinct Python contracts, including 184 baseline tests and four focused final-audit regressions, with zero failures or skips. Debug, Release and ASan/UBSan passed both native CTests per build with strict compiler warnings. Sanitizers instrumented the C++ targets. Ruff and offline dependency lock and consistency checks passed. The Part 07 disassembly, ELF metadata and static-feature reference comparisons were repeated. The repository schema and all preceding evidence contracts are unchanged.

All three final headless commands exited 0 and finalized their exports. Wall time was 28,892 ms for O0, 24,812 ms for O2 and 14,376 ms for stripped. A real O0 run with a one-second internal analysis limit returned GHIDRA_ANALYSIS_TIMEOUT and produced no analysis document.

The final audit rejects unsupported address spaces, records over 64 KiB, undeclared omitted bodies, duplicate or trailing records, and symlink or hardlink export substitution. The reviewed exporter is opened without following symbolic links and copied exclusively. Residual process-group children are stopped even when the launcher exits successfully. The project stays on disk for the final resource check before private-directory cleanup.

Focused tests distinguish actual engine execution, synthetic evidence validation and controlled process probes. Coverage includes discontiguous ranges, external observations, altered snapshots, malformed exports, missing or incompatible tools, nonzero exit, timeout, log and export caps, process cleanup and Linux file-size enforcement. No target was executed, patched or downloaded.

A36–A40 have local evidence. A35 remains blocked pending repetition in the approved isolated Ubuntu environment. The booklet's O0 GUI inspection is deferred in that VM. A06, A09, A12, A16 and A17 remain blocked. Real PE headless analysis requires an approved compiler-generated PE fixture. A41–A75 remain `NOT RUN`. [Acceptance matrix](../acceptance.md) · [Deferred validation](../deferred-runtime-validation.md)
