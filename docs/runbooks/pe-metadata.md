# PE32+ metadata

Use the locked Linux CPython 3.12 environment and an operator-reviewed Part 02 fixture manifest. The fixture-ID adapter creates a job-private snapshot through Part 03. The internal `analyze_snapshot` entry also accepts existing ingestion evidence, whose identity and authorization are rechecked against the trusted manifest and effective configuration. An approved digest ties bytes to the reviewed manifest. Compiler provenance and operator authorization remain separate review decisions.

```python
from pathlib import Path

from src.binarylab.adapters.pe import analyze_fixture
from src.binarylab.config import load_config

root = Path.cwd()
config = load_config(root / "configs/default.toml")
document = analyze_fixture("score-pe-od", repository=root, config=config)
```

The example ID is available only after the approved Windows build has been produced, transferred into the trusted fixture workspace with its provenance, and added to the reviewed manifest. Never execute the executable to obtain metadata.

## Supported images and preflight

This stage accepts ordinary AMD64 PE32+ executable images for the Windows GUI or CUI subsystems. DLLs, including project-authored DLLs, and driver, CLR, PE32, and other architecture support are outside this implementation. Recognized packing indicators are rejected. Static section indicators cannot establish the absence of packing.

Bounds are checked before reading the DOS header pointer, PE signature, COFF header, optional header, data directories, and section table. The preflight checks declared header/image sizes, alignment, executable entry backing, raw and virtual section spans, and the legacy COFF symbol/string table spans when present. The section limit is the lesser of the configured limit and the PE image limit of 96. At most 16 standard directory slots are accepted. Nonempty ordinary directories must be wholly backed by one section. This intentionally excludes unusual images with directory spans across sections or in headers.

## Worker and evidence

The parent preflights the bytes read while verifying the Part 03 snapshot descriptor. That read stops at the expected snapshot size plus one overflow-detection byte. The parent rewinds the same read-only descriptor to offset zero and passes it as standard input. The subprocess separately checks the exact byte count and SHA-256 before calling LIEF. Other descriptors are closed on spawn. The worker receives no fixture path and inherits no parent credentials or environment beyond the fixed locale. Its working directory is private and temporary. The selected LIEF wheel is 0.17.6, whose API uses `lief.PE.parse`, `Header.MACHINE_TYPES.AMD64`, `PE_TYPE.PE32_PLUS`, `optional_header.addressof_entrypoint`, `Section.pointerto_raw_data`, and `Section.sizeof_raw_data`. Basic directory metadata comes from `data_directories`. The API exposes `cert_dir` and `has_signatures`. Signature parsing is disabled, so `has_signatures` is not used as evidence of absence. Import, export, resource, relocation, exception, and ARM64X parsing options are disabled.

The adapter transport is capped at 32 MiB and also follows the configured file limit. The worker deadline is the lesser of the job timeout and 30 seconds. Output is capped at the lesser of the report limit and 1 MiB, with stderr discarded. The Linux worker enforces a 512 MiB virtual address-space cap, a CPU limit, and zero regular-file output and core-dump limits. Setup fails closed if required limits are unavailable. The address-space cap does not specify a physical memory quota. The parent kills and reaps the process group on timeout or output overflow. This subprocess still shares the operator's OS user and filesystem and network namespace. The verified offline VM remains the primary security boundary. A06 is open.

Parser observations must match the checked layout before normalizing. The canonical snapshot is reverified after the worker and its inode must still match the pinned descriptor. Descriptor pinning and mode bits do not establish absolute immutability against a privileged or same-user process. The existing analysis schema is unchanged. The document uses `PARTIAL` and `METADATA_ONLY` with stable run, binary, and config identities. Section IDs follow table order. Names, raw and virtual spans, and LIEF provenance populate the existing core. `extensions.binarylab.pe` contains PE header fields, preferred image base and entry VA, the entry RVA and file offset, file and section alignment, image type, section characteristics and backing sizes, directory addresses and signature presence. The runtime image base remains unknown. Later pipeline stages remain unmeasured.

## Address mapping and certificates

Mapping uses half-open non-overlapping spans. Compute the delta by subtracting the section's RVA, and require the entire request to fit in the file-backed length and actual file size. Use the lesser of raw size and declared virtual extent. A zero virtual size uses the raw size as the effective extent. The physical raw span includes padding, but RVA translation excludes padding beyond the virtual extent and zero-filled virtual tails. Virtual-only and empty sections supply no file-backed mapping.

Header RVAs are outside the mapping scope. For a zero-length request, a unique file-backed start, interior point or one-past-end boundary is accepted. A shared boundary is ambiguous. A preferred virtual address is the checked image base plus RVA. It does not establish where ASLR loads an image.

Directory index 4 is the certificate table and uses a `file_offset`. Its offset and size must be eight-byte aligned, the span must be in bounds and separate from header and raw section data. A present in-bounds table is reported as `present`, a zero slot as `not_observed`, and an omitted slot as `unknown`. Presence records table bytes only. Certificate content, authenticity, chain validity and publisher trust are outside scope.

## Real fixture reference checks

On the verified Windows x64 build environment, produce and record the approved variants through the Part 02 workflow. Run `dumpbin /headers` and `dumpbin /imports` on the same measured bytes. Preserve version, exit status and output. Confirm the machine and PE32+ magic, then compare entry RVA and every raw section offset with the adapter result from the integrity-verified snapshot. Record section order, field values, discrepancies, and the post-analysis digest. Import output is reference evidence for a later phase. Any equivalent read-only tool must be identified separately from dumpbin. [Deferred validation](../deferred-runtime-validation.md)
