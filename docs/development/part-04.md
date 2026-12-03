# Part 04 · PE32+ metadata and safe address mapping

Technical reference: the v0.1 booklet, December 2, 2026, pages 14–15 and Appendix B.

## Repository and fixture preflight

The repository is private and defaults to `main`. GitHub confirmed that PR #3 merged at `aca4b1ff45ba200980669da0cd008509face1586`. The initial `feature/safe-ingest` tree was clean and matched updated `origin/main`. The 66 inherited Python tests, two native Release CTest cases and Ruff passed before the local `feature/pe-metadata` branch was created from that merge commit.

At delivery preflight, the local branch still descended from merged Part 03 and had 11 uncommitted Part 04 files. A fresh fetch confirmed the base, and all 94 pre-audit tests passed.

The fixture workspace contained only the three approved ELF artifacts and their manifest. No approved compiler-generated PE fixture, MSVC environment, or verified MinGW x64 cross-compiler was available. Accordingly no real PE extraction, dumpbin run, or independent PE reference comparison was performed. The Part 02 toolchain and existing ELF artifacts were reused.

## Implementation and observations

The adapter accepts a manifest fixture ID, uses Part 03 ingestion, reads the identity-verified byte stream, checks PE structure before spawning LIEF, and revalidates the original snapshot after the worker. The checked layout and LIEF observations must agree before the adapter emits `PARTIAL` evidence through the existing schema. The worker receives the pinned read-only snapshot descriptor on stdin, a minimal environment and a wall deadline. Response size and Linux process resource limits are bounded. The worker does not establish VM or network isolation.

The layout implements the booklet's subtraction-based checked-span contract in Python without a native binding. It preserves file offsets, RVAs, preferred VAs and unknown runtime VAs. Whole-span mapping excludes headers, zero-filled tails and raw padding, and rejects raw/virtual overlap and ambiguous zero-length boundaries. The certificate table uses a checked file offset directly. [PE metadata runbook](../runbooks/pe-metadata.md)

CPython 3.12.14 used LIEF distribution `0.17.6`, module build `0.17.6-08dc3b7f`, from the existing locks. Real LIEF parsed the inert test shape and agreed on the AMD64 and PE32+ enums, image base, entry point, alignments, section count and fields, and directory entries. Introspection confirmed `has_signatures`, `cert_dir`, and certificate directory type value 4. Signature parsing remained disabled. Additional real LIEF synthetic runs exercised all three presence states. One normal synthetic evidence case yielded entry RVA `0x1000`, file offset `0x200`, and preferred entry VA `0x140001000`. These are synthetic observations. Crash, parser exception, timeout, excess output and snapshot mutation tests inject controlled failures.

## Final security audit

The adapter now accepts existing ingestion evidence through the internal snapshot entry point and rechecks its manifest record and configuration. The parent bounds verification by the expected snapshot size plus one detection byte, then rewinds and passes that same read-only descriptor. The worker rehashes its input before invoking LIEF. Post-processing checks compare the canonical snapshot with the pinned inode after revalidation. Tests confirmed that a byte-identical path replacement still causes rejection and that a missed digest blocks parser entry. A real subprocess test verified that an unrelated inheritable descriptor was closed.

The worker reports missing resource-control capability through a distinct sanitized failure. Tests measured the virtual address-space, CPU, regular-file and core-dump limits inside the subprocess, forced startup and parser failures, and verified timeout and response-cap termination and reaping. The 30-second and 1 MiB limits and the configured 16 MiB default file limit were preserved. The low-section-alignment rule rejects mismatched raw offsets and RVAs, and certificate table sizes must use eight-byte alignment.

The staged review covers only these 11 source, test and documentation files. Workspace fixtures, job snapshots and native test builds remain ignored. No host or VM settings changed and no analysis engine other than locked LIEF was invoked.

## Verification

| Check | Observed result |
| --- | --- |
| `python3 -m unittest discover -s tests/contracts -v` in the locked environment | 102 passed, including 66 inherited and 36 Part 04 cases. Zero failures and skips. |
| `ruff check .` and `scripts/check_toolchain.py` with the locked interpreter | Passed. 36 installed packages were checked. No dependency or analysis schema changes. |
| GCC 14.2.0, Debug and Release CMake builds and CTest | 2/2 in each. `-Wall -Wextra -Wpedantic -Werror` used. |
| GCC Debug ASan/UBSan CTest | 2/2. Both sanitizers set to halt on error for the native reader test. The other case checks compilation. The Python worker and LIEF are outside this sanitizer coverage. |
| `python3 scripts/fixture.py verify`, ELF Part 03 ingestion and snapshot revalidation | All three verified. Source/artifact measurements matched existing approved digests. This run performed no ELF metadata parsing. |
| Target and artifact checks | No target executed or downloaded. Test PE data was synthetic and temporary. Local job artifacts remained ignored. |

The ELF regression measured O0 at 17,200 bytes with digest `f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63`, O2 at 17,552 bytes with digest `70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf`, and stripped at 14,384 bytes with digest `227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936`.

## Acceptance and progression

**Recommendation: CONDITIONAL.** Linux source and synthetic LIEF, structural and mapping tests are ready for review. A18–A20 passed. A16–A17 remain blocked by the absent real PE fixture and independent reference evidence. A06, A09 and A12 remain blocked and A21–A75 remain `NOT RUN`. Part 05 requires user approval of Part 04 and can use the verified ELF fixtures and the ingestion and isolation contracts when authorized. Real PE and isolation gates remain open. [Acceptance matrix](../acceptance.md) · [Deferred validation](../deferred-runtime-validation.md)
