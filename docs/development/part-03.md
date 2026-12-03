# Part 03 · Safe ingestion and checked reader

Technical reference: the v0.1 booklet, December 2, 2026, pages 12–13 and Appendix B.

## Preflight

GitHub confirmed a private repository, default branch `main`, and PR #2 merged at `809dc9a507418255e90f79fc800a3a423f8f2ead`. The initial `feature/toolchain-fixtures` tip `9a2b0c25d6501ad078c1ec2d8827a3c7ba585148` was clean and its tree matched the updated `origin/main`. Created local `feature/safe-ingest` from that merge commit after the locked-environment baseline passed. The initial system-Python probe recorded five missing-`jsonschema` errors and seven skips. The locked CPython 3.12 environment passed all 35 baseline Python tests without skips. The initial native compile contract and repository-wide Ruff passed.

## Implementation and verification

The Python modules implement trusted manifest loading, descriptor-relative Linux secure open, fixed structured errors, bounded copy, no-replace publication, evidence identity and snapshot revalidation. No schema, default config or dependency lock was changed. The C++17 library checks spans, size conversions, destination capacity, reader state and basic signatures independently of Python. [Operating contract](../runbooks/safe-ingestion.md)

| Command or campaign | Observed result |
| --- | --- |
| `python3 -m unittest discover -s tests/contracts` in the locked environment | 66 distinct Python tests passed, including 35 inherited and 31 Part 03 tests. No failures or skips in the final run. |
| `python3 -S -m unittest discover -s tests/contracts -p test_config.py` | 11 existing checks repeated successfully. |
| `ruff check .` and `python3 scripts/check_toolchain.py --python <locked-venv-interpreter>` | Passed. The 36 installed packages match the lock. |
| CMake configure/build and `ctest --test-dir <build> --output-on-failure` in Debug and Release | 2/2 each, including the existing compile contract. GCC 14.2.0 with C++17 and `-Wall -Wextra -Wpedantic -Werror`. |
| Debug with `-DBINARYLAB_SANITIZERS=ON` and CTest | 2/2 passed. The reader and reader test use GCC ASan and UBSan, with both set to halt on error. The compile-contract case only compiles. |
| `python3 scripts/fixture.py verify`, the internal ingestion entry point, and snapshot revalidation | All three approved ELF fixtures and snapshots verified. |

The negative checks cover manifest schema and approval failures, duplicates, absolute and traversal paths, direct and intermediate symlinks, weak permissions, unsafe jobs paths, non-regular input, and remote schema reference rejection. An opened inode remains pinned even when its pathname is replaced. Hash/size mismatch, growth beyond the streaming limit, premature EOF, interrupted reads, publication failures, and directory sync failure left no successful snapshot. A UUID collision preserved the prior snapshot, and cleanup preserved unrelated files.

## Final security audit

The final audit reproduced the 59-test local baseline before changes. Seven focused tests were added without modifying the inherited tests. The final 66-test run had no failures or skips. Device-type and missing-capability fault tests use mocks. Linux directory, FIFO and socket tests use actual filesystem objects. Windows secure-open remains unsupported.

Revalidation now rejects malformed or noncanonical UUIDs, binary IDs, recorded configurations and sizes before reading. It sanitizes invalid run IDs and checks the job and snapshot permissions. The manifest rejects blank or non-printable compiler identity and version. Directory traversal transfers descriptor ownership before closing each parent. When cleanup also fails, a fixed diagnostic identifies the need to inspect the private job without echoing the operating system path. The failure returns no ingestion evidence. Tests cover a fault that leaves a pending file but no final snapshot name.

The manifest and schema have a 1 MiB implementation ceiling each, and the stream chunk ceiling is 64 KiB. A read uses at most one extra byte to detect overflow. The 16 MiB default fixture limit is an unchanged effective configuration policy. The native caller supplies the verified file size, maximum allowed size and existing buffer capacity. The reader allocates no input-controlled output buffer. Full analysis and process-wide resource limits are later work.

## Actual ingestion measurements

Existing Part 02 outputs and their recorded GCC 14.2.0 provenance were reverified and reused. The fixture C source SHA-256 before and after was `2ba63734b670a6beacb970532c6c4e6ecd71f71fae9733360e5b69cf43b70eac`. Source binary bytes, sizes, modes, and modification/change timestamps matched before and after ingestion. Each snapshot used mode `0400` and a separate `0700` UUID job directory. The effective config SHA-256 was `eb260269811ede708d3b56eb941e5f16604c828e0f6c37c5b2d39bf51709989a`.

| Fixture ID | Run ID | Bytes | Source and snapshot SHA-256 |
| --- | --- | ---: | --- |
| `score-elf-o0` | `6bfeaef4-0226-447b-be87-c11ee35ab187` | 17200 | `f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63` |
| `score-elf-o2` | `b5a9524b-1085-4db2-bb97-69d9ee612e77` | 17552 | `70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf` |
| `score-elf-stripped` | `22b9b783-4d65-4c99-8498-b84aed1bf6b6` | 14384 | `227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936` |

## Acceptance and progression

A11, A13, A14 and A15 passed. Linux A12 subchecks passed. The full A12 criterion remains blocked by absent Windows reparse-point and ACL evidence. A06 and A09 remain blocked, and A16–A75 remain `NOT RUN`. No target fixture was executed or downloaded. No analysis engine or external process was invoked by ingestion. The executed native test program used only project-authored synthetic data. No VM, security settings or analysis-network policy were changed. Local jobs and build outputs remain ignored. [Acceptance matrix](../acceptance.md)

**Recommendation: CONDITIONAL.** Linux source and observed Linux runtime checks are ready for review. Full runtime acceptance remains blocked. After user approval, Part 04 can develop the PE metadata adapter's platform-independent source against the snapshot and reader contracts and controlled synthetic inputs. Real PE validation requires approved PE x64 fixture evidence from A09. Actual Windows ingress validation and verified VM isolation remain required for their runtime gates. [Deferred validation](../deferred-runtime-validation.md)
