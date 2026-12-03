# ELF64 metadata

Use the locked CPython 3.12 and LIEF 0.17.6 environment on Linux. The operator maintains the trusted fixture manifest. The adapter accepts a fixture ID or prior ingestion evidence through the internal Python interface in `src.binarylab.adapters.elf`.

```python
from pathlib import Path

from src.binarylab.adapters.elf import analyze_fixture
from src.binarylab.config import load_config

root = Path.cwd()
config = load_config(root / "configs/default.toml")
document = analyze_fixture("score-elf-o0", repository=root, config=config)
```

## Supported metadata

- ELF64 little-endian x86-64 `ET_EXEC` and `ET_DYN` with ordinary numbering and at least one nonempty `PT_LOAD` memory span. Object type is separate from image kind. `ET_EXEC` yields `executable`. For `ET_DYN`, `DF_1_PIE` with a nonzero entry yields `pie`. A validated, nonempty `DT_SONAME` string with neither a PIE flag nor a `PT_INTERP` segment yields `shared_library`. Inconclusive combinations yield a null image kind.
- Sectionless files declare no section-header offset, count or name-table index. The section-header entry size can be zero or 64. The adapter emits an empty section array and an `ELF_SECTIONLESS` limitation. Extended counts and string-table indices raise `ELF_UNSUPPORTED_VARIANT`. Other classes, byte orders, machines, object types, invalid versions and malformed ranges fail before LIEF.
- A zero entry has null addresses and status `absent`. A nonzero entry preserves its link-time VA. Its file offset is emitted when the full one-byte span maps uniquely. Status is `unmapped` or `ambiguous` when the corresponding mapping checks fail. Runtime load address is null, including for PIE.
- Section and segment IDs use the zero-based on-disk header index, such as `elf-section-25` and `elf-segment-5`. Known types have explicit names and raw values. An unlisted type is labeled `SHT_UNKNOWN_<hex>` or `PT_UNKNOWN_<hex>` when LIEF agrees on the raw value. Unexplained differences return a controlled worker response error. Segment flag bits 4, 2 and 1 yield `read`, `write` and `execute`. Raw flags remain available.

## Structural and mapping checks

Preflight checks identification, ELF version and header sizing, program and section table bounds and separation, load spans, alignment and table references before LIEF processes bytes. It requires little-endian encoded header sizes of 64, 56 and 64 bytes for the ELF, program and section headers respectively. The configured file-size and section-count limits apply together with a conservative limit of 256 program headers. A section-name string table must be a nonempty file-backed string table with boundary NUL bytes. Name references are bounded to the table and the decoded name must be printable UTF-8 with at most 1,024 encoded bytes. Allocated section addresses must respect their declared alignment. A bounded `PT_DYNAMIC` scan considers at most 4,096 entries. A SONAME reference must resolve to a nonempty, bounded string in a uniquely file-backed `DT_STRTAB` range of `DT_STRSZ` bytes. The worker and preflight must agree on the name. The report exposes the inferred image kind.

The mapper uses `delta = va - p_vaddr` and `file_offset = p_offset + delta`. The entire requested span must be backed by a unique `PT_LOAD`. The segment itself must fit within the verified snapshot, have `p_filesz <= p_memsz` and meet its declared alignment and offset/VA congruence. Unsigned 64-bit span checks use subtraction. A zero-length request can map at the exact end of a unique nonempty file-backed span. Overlap with another live load makes a translation ambiguous, including coincident translations and overlap backed only by memory in the second load. Non-load containment, such as `PT_NOTE` inside a load, is allowed. Empty loads provide no mapping.

`SHT_NOBITS`, including `.bss`, has a declared offset and size for reference and a null file span. Allocated nonempty NOBITS keeps its link-time virtual span. A zero-filled load tail provides no file bytes. Non-allocated sections always have a null virtual span. Empty sections and segments have null spans for zero extents, with declared offsets and sizes retained in the extension.

## Worker and evidence contract

The adapter checks current manifest approval, the effective configuration hash, size, digest and the canonical snapshot path. The worker receives the same read-only descriptor as stdin. A private temporary directory, isolated Python interpreter, fixed arguments, minimal environment and closed unrelated descriptors limit process access. The worker verifies the exact byte count and SHA-256 before parsing. Ceilings are 32 MiB of input, 30 seconds of wall time, 1 MiB of worker output and 512 MiB of address space. Lower configured input, deadline and report limits apply. Linux resource limits also bound CPU time and disable core and regular-file output. The transport terminates and reaps failed workers. The canonical snapshot and inode are reverified after the worker.

LIEF 0.17.6 is called with `lief.ELF.parse(bytes, ParserConfig)`. The adapter cross-checks LIEF header, section, segment and classification observations against preflight before producing evidence. Symbol and version extraction, notes, overlays and relocation parsing are disabled in the worker where supported. The bounded worker runs inside the operator's required offline VM for final runtime acceptance. [Deferred runtime validation](../deferred-runtime-validation.md)

The existing Draft 2020-12 analysis schema validates common sections, segments, address spaces, provenance, identity, limits and the format-specific extension `extensions["binarylab.elf"]`. File and ELF link-time addresses use lowercase hexadecimal. Reports use `PARTIAL` with `METADATA_ONLY`. Dependency, symbol, disassembly and graph results are unimplemented in Part 05. [Analysis schema](../../schemas/analysis-v1.json)

## Independent reference comparison

From the repository root, verify the approved Part 02 fixtures and collect an ignored local record.

```sh
python3 scripts/fixture.py verify
python3 -m scripts.verify_elf_metadata > workspace/elf-reference-part05-final.json
```

The verifier ingests each approved ID and invokes GNU `readelf -h -W`, `readelf -l -W`, `readelf -S -W`, `readelf -d -W` and `nm -n` on the pinned snapshot via its Linux descriptor. It compares headers, all load rows and section rows, independently derives each entry file offset, records selected dynamic and symbol observations, and reverifies the snapshot. Target binaries are never executed. [Measured results](../development/part-05.md)
