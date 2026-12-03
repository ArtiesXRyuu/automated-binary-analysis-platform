# Part 07 · Verified code ranges and bounded Capstone disassembly

The repository is private and defaults to `main`. PR #6 was merged into `main` at `40fe1e626a90cbfb675f246c97f075020399a506`. The local `feature/disassembly` branch uses that base. The work follows the technical booklet v0.1 pages 20–21 and Appendix B.

The disassembly stage adds manifest-authorized symbol range identities, independent ELF symbol observations and checked ELF and PE mapping contracts. It preserves metadata, static features and the existing analysis schema. The Capstone worker receives the pinned read-only snapshot descriptor and verified ranges and checks input size and SHA-256 before decoding. The parent checks the canonical snapshot's digest and inode after processing. The locked Capstone package is `5.0.9`. The Python binding reports `5.0.7` and the native API reports `5.0` (`1280`). The final audit matched the cached wheel SHA-256 to the dependency and tool locks. The loaded binding file and `libcapstone.so` were inside the locked environment and matched the wheel byte for byte. x86-64 and Intel syntax are selected explicitly and skip-data is disabled. [Disassembly contract](../runbooks/disassembly.md)

## Controlled observations

The booklet's six-byte synthetic vector at `0x1000` decoded as `mov eax, 7` at `0x1000` and `ret` at `0x1005`, with two instructions, six decoded bytes, and `partial=false`. The truncated synthetic vector retained its five-byte prefix and reported `UNDECODABLE_OR_TRUNCATED` at `0x1005`. Bounded synthetic PE input exercised the raw file-backed span, rejected padding and virtual-only bytes, and verified two ranges sharing a three-instruction budget. The three instructions were split two and one, with global exhaustion recorded for the second range. A separate 257-byte case stopped on the 256-instruction ceiling and retained the prefix.

## Approved ELF comparison

`python3 scripts/fixture.py verify` passed before and after the campaign. The approved source `fixtures/src/score.c` and all three original artifacts retained their hashes, sizes, inode identities and modification times. Part 02 compiler provenance records GCC 14.2.0 for x86-64 Linux. The artifacts were reused. The reference record includes the run IDs, configuration hash and binary identities.

| Fixture | Bytes | SHA-256 |
| --- | ---: | --- |
| `score-elf-o0` | 17200 | `f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63` |
| `score-elf-o2` | 17552 | `70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf` |
| `score-elf-stripped` | 14384 | `227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936` |

GNU readelf, nm and objdump from Debian Binutils 2.44 ran on the verified snapshots. GNU nm corroborated the addresses and sizes observed by readelf. All six eligible ranges decoded completely. GNU objdump agreed on the address, size, encoded bytes and normalized mnemonic of **50 instructions**. All six comparisons required complete decoding. No discrepancies remained after the documented mnemonic aliases were applied. The stripped fixture had no independently established boundaries for these functions, so its disassembly status was `UNKNOWN`. Its snapshot and preserved metadata still verified.

| Fixture | Symbol | Link-time VA | File offset | Decoded bytes | Instructions |
| --- | --- | --- | --- | ---: | ---: |
| O0 | `classify` | `0x1129` | `0x1129` | 40 | 14 |
| O0 | `sum_small` | `0x1151` | `0x1151` | 41 | 13 |
| O0 | `main` | `0x117a` | `0x117a` | 27 | 10 |
| O2 | `classify` | `0x1140` | `0x1140` | 22 | 9 |
| O2 | `sum_small` | `0x1160` | `0x1160` | 6 | 2 |
| O2 | `main` | `0x1040` | `0x1040` | 3 | 2 |

This comparison is stored in ignored `workspace/disassembly-part07-final.json`. Ghidra-based comparison remains A35 and is deferred. [Closure procedure](../deferred-runtime-validation.md#a35--ghidra-and-capstone-comparison)

## Regression and acceptance

| Check | Observed result |
| --- | --- |
| Initial baseline | 149 inherited Python tests, Ruff and native Release CTest 2/2 passed. |
| Final Python contracts | 168 distinct tests passed, comprising 165 baseline tests and three final audit regressions. No failures or skips. |
| Native Debug, Release and ASan/UBSan | Both distinct CTests passed in all three GNU 14.2.0 builds. Sanitizers instrumented C++ only. |
| Dependencies and lint | Offline lock and environment consistency checks passed with 36 installed packages. Repository-wide Ruff passed. |
| Real fixture verification | Manifest, snapshot integrity, symbol boundaries and GNU instruction comparisons passed. |

The final audit added exact comparison of every returned instruction's bytes with the corresponding byte slice on the pinned descriptor. A structurally valid response containing a different operand encoding is rejected. The audit also verified that an exactly exhausted global budget completes the first range and leaves the later range undecoded, and that Linux applies CPU, address-space, core-file and file-size limits before engine load. The standalone ELF and static-feature verifiers passed all 15 and 12 of their reference invocations respectively.

Tests cover invalid spans, ambiguity, executable permissions, padding, NOBITS, raw and virtual tails, overflow, worker crash, output overflow, timeout and reaping, invalid responses, and post-worker snapshot replacement. The audit found no generated binaries, sensitive paths or raw logs in the proposed changes. No target fixture was executed, patched or downloaded. The implementation uses static, approved educational inputs only.

A31–A34 passed. A35 remains blocked pending genuine Ghidra output. The previous runtime requirements A06, A09, A12, A16 and A17 remain blocked. A36–A75 remain `NOT RUN`. [Acceptance matrix](../acceptance.md)
