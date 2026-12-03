# Part 05 · ELF64 metadata and static fixture validation

Part 05 implements the ELF64 little-endian x86-64 metadata contract on `feature/elf-metadata`, based on the technical booklet v0.1, pages 16–17 and Appendix B. The private repository defaults to `main`. PR #4 was merged into `main` at `8d6036628aa91b32ffac5fb2fd1ae9291713804f`, which is the local Part 05 base. Before editing, the 102 existing Python contracts, two native Release CTests and repository-wide Ruff passed.

The structural preflight validates the ELF identification and complete header tables before starting LIEF. It preserves sectionless ELF explicitly and rejects extended numbering. Checked `PT_LOAD` translation requires a unique file-backed mapping, rejects ambiguous overlaps, and excludes zero-filled tails and NOBITS from file-backed spans. The observed LIEF package is 0.17.6, build `0.17.6-08dc3b7f`. API review covered `ELF.parse`, header properties, typed section and segment properties, raw permissions, physical and virtual sizes, and the presence of dynamic and symbol APIs. The worker consumes only the metadata needed in this part. It disables optional symbol, note, overlay, version and relocation parsing. Common evidence uses the existing schema and `extensions["binarylab.elf"]`. The PE extension and regression assertions retain their prior behavior. [ELF runbook](../runbooks/elf-metadata.md)

## Approved artifacts and snapshot integrity

`python3 scripts/fixture.py verify` verified all three existing approved Part 02 artifacts and their build provenance. The source `fixtures/src/score.c` has SHA-256 `2ba63734b670a6beacb970532c6c4e6ecd71f71fae9733360e5b69cf43b70eac`. The checked build record reports `x86_64-linux-gnu-gcc-14 (Debian 14.2.0-19) 14.2.0`, target `x86_64-linux-gnu` and GNU ld 2.44. It records exit 0 for the `-O0 -g` and `-O2 -g` builds and for GNU strip with `--strip-debug --strip-unneeded` on a separate O0 copy. The original artifacts were reused.

| Approved fixture | Bytes | SHA-256 |
| --- | ---: | --- |
| `score-elf-o0` | 17200 | `f143b7eeac292225a7fb77daa9b9560a6eab70fe3fa00409f8b2c830c30c7a63` |
| `score-elf-o2` | 17552 | `70115a070ec64450e0cbefde56f4f900134cb723615a9ba83ddf3d1c0cf114cf` |
| `score-elf-stripped` | 14384 | `227b2a7b48a5ad2507b22b26c6676d0df72df05d5baf715a106ee149012d5936` |

Part 03 ingestion issued separate run IDs, with binary IDs derived from the hashes above. The effective configuration SHA-256 for each run was `eb260269811ede708d3b56eb941e5f16604c828e0f6c37c5b2d39bf51709989a`. Size, digest and canonical snapshot identity passed before and after the worker and after all reference tools. Measurement before and after the final run also agreed for the original source and all three artifacts, including size, digest, inode and modification time.

| Fixture | Final audit run ID |
| --- | --- |
| O0 | `b31a23dd-4de9-47ca-8b9f-1f3bfb579f12` |
| O2 | `9ae75b77-0a03-43a9-8222-8e3d54962e02` |
| Stripped | `0706aa7f-eeba-4f2b-a469-3887581d2af3` |

## Independent reference comparisons

`python3 -m scripts.verify_elf_metadata` used GNU readelf and GNU nm from Debian Binutils 2.44. For each fixture, `readelf -h -W`, `readelf -l -W`, `readelf -S -W`, `readelf -d -W` and `nm -n` each exited 0. The sanitized record in ignored `workspace/elf-reference-part05-final.json` contains the argument templates and statuses, header values and all compared rows.

All three headers matched ELF64, little endian, machine x86-64, `ET_DYN`, object version 1, flags 0, header length 64, program table offset 64 with 56-byte records, and 64-byte section records. Each had evidence of PIE from `DF_1_PIE`. The entry offsets were also independently derived from the `readelf` load rows.

| Fixture | Entry link VA and file offset | Program headers | Section headers | Section table file offset | Section name index |
| --- | --- | ---: | ---: | ---: | ---: |
| O0 | `0x1040` | 14 | 36 | `0x3a30` | 35 |
| O2 | `0x1050` | 14 | 38 | `0x3b10` | 37 |
| Stripped | `0x1040` | 14 | 28 | `0x3130` | 27 |

All four `PT_LOAD` rows per fixture matched in file offset, virtual and physical address, file size, memory size, flags and 4,096-byte alignment. Physical addresses matched the listed VAs.

| Fixtures | File offset | VA | File bytes | Memory bytes | Flags |
| --- | --- | --- | ---: | ---: | --- |
| All | `0x0` | `0x0` | 1520 | 1520 | R |
| O0 and stripped | `0x1000` | `0x1000` | 417 | 417 | R E |
| O2 | `0x1000` | `0x1000` | 369 | 369 | R E |
| O0 and stripped | `0x2000` | `0x2000` | 332 | 332 | R |
| O2 | `0x2000` | `0x2000` | 296 | 296 | R |
| All | `0x2e00` | `0x3e00` | 528 | 536 | RW |

All 36 O0, 38 O2 and 28 stripped section rows matched in index, name, type, file offset, size, allocated VA, entry size, link, info and alignment. Each fixture lists `.bss` as `NOBITS`, with reported offset `0x3010`, link VA `0x4010`, size 8 and a null evidence file span. The last load's 8-byte memory-only tail starts at that VA.

`readelf -d -W` showed `FLAGS_1 PIE` and `NEEDED libc.so.6` for each fixture. These are reference observations. The source expects `classify`, `sum_small` and `main`. `nm -n` independently found the following text symbols.

| Fixture | `classify` | `sum_small` | `main` | Diagnostic |
| --- | --- | --- | --- | --- |
| O0 | `T 0x1129` | `T 0x1151` | `T 0x117a` | None |
| O2 | `T 0x1140` | `T 0x1160` | `T 0x1040` | None |
| Stripped | — | — | — | `no symbols` |

## Regression and security

| Check | Result |
| --- | --- |
| `python3 -m unittest discover -s tests/contracts -v` | 127 distinct tests passed, 102 inherited and 25 Part 05 tests, with zero failures or skips. The new tests cover inert layout and mapping cases, substitute-worker transport behavior, mocked integrity changes, and real LIEF runs on synthetic section and sectionless inputs. |
| Approved fixture reference verifier | Three real compiler-generated artifacts passed all field comparisons. These are separate from the Python unit and contract suite. |
| `ruff check .` | Passed. |
| `python3 scripts/check_toolchain.py --python <locked-python>` | Offline lock and environment synchronization passed. All 36 installed packages were consistent. |
| Native Debug and Release | GNU C++ 14.2.0 built with `-Wall -Wextra -Wpedantic -Werror`. Both distinct native CTests passed in each fresh final-audit build. |
| Native ASan/UBSan | The two native CTests also passed in Debug with `BINARYLAB_SANITIZERS=ON`, leak detection, and halt-on-error. Instrumentation covered the C++ targets. |

The final audit corrected two validation gaps. ELF now rejects misaligned allocated section addresses and requires a bounded string from the declared dynamic string table before considering a SONAME. The worker checks the same name using LIEF. For `ET_DYN`, PIE requires an observed flag and a nonzero entry. The shared-library classification requires a valid SONAME and the absence of a PIE flag and interpreter segment. Ambiguous evidence leaves the image kind unknown. Tests verify both corrections, demonstrate that the GNU reference comparison rejects altered load permissions, and inspect the ELF worker's actual Linux resource limits. The existing PE resource and failure checks ran through the same transport. The final ELF test observes the child exit after a crash and its termination after timeout or output overflow.

The ELF negative checks cover approval and effective-configuration drift, raw digest and length, snapshot inode replacement, malformed worker responses, crashes, timeouts and output limits. The PE regression retains checks for descriptor closure, worker reaping, environment and resource limits. The analysis workflow used static readers only. No fixture execution, external sample download, or host or VM setting change occurred. Generated artifacts and raw logs remain in ignored local workspace directories. The dependency locks, analysis schema and roadmap are unchanged.

## Acceptance

A21–A25 passed. Sectionless support was demonstrated on an approved synthetic ELF with a zero entry and observed SONAME. The three real fixtures all have normal section numbering. Extended numbering is explicitly unsupported and was tested. The final audit repeated the approved ELF fixture adapter and reference comparison in the Debian workspace. The offline Ubuntu runtime and PE gates A06, A09, A12, A16 and A17 remain blocked. A26–A75 remain `NOT RUN`. Part 06 work requires Part 05 review and explicit approval. [Acceptance matrix](../acceptance.md) · [Deferred runtime validation](../deferred-runtime-validation.md)
