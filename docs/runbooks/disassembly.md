# Bounded disassembly

The Linux workflow uses the locked development environment and an approved educational fixture. Begin with ingestion evidence. Request manifest-authorized symbol IDs or omit the selection to check all eligible identities from the manifest.

```python
from pathlib import Path

from src.binarylab.config import load_config
from src.binarylab.disassembly import analyze_snapshot
from src.binarylab.ingest import ingest_fixture

root = Path.cwd()
config = load_config(root / "configs/default.toml")
evidence = ingest_fixture("score-elf-o0", repository=root, config=config)
report = analyze_snapshot(evidence, ("symbol-classify",), repository=root, config=config)
```

## Range authorization and mapping

The entry point rechecks fixture approval, effective configuration, size and SHA-256. ELF symbol names come from the approved manifest's expected source functions. GNU `readelf -s -W` reads the verified descriptor. Only defined function symbols with an independently observed nonzero size establish boundaries. Conflicting or missing records stay unavailable. The worker receives the validated offsets and lengths of these bounded ranges. An entire executable section is never used as a substitute boundary.

ELF addresses use `elf_link_va`. Each byte range must map uniquely to one executable and file-backed `PT_LOAD` span. Where section headers are present, the observed symbol must belong to a unique allocated executable section and the section's file offset must agree with the load mapping. NOBITS and virtual tails are excluded. Distinct selected ranges may not overlap in virtual addresses or file offsets.

The PE mapping contract uses `pe_rva` and requires an executable, initialized section. Both the declared virtual span and the physical data must cover the range. Raw padding, virtual-only tails and ambiguous mappings are rejected. This contract and the actual decoder have synthetic PE coverage. Production PE range planning reports independent symbol boundaries unavailable until an approved source of PE function extents is verified.

## Decoder and evidence

The locked Capstone distribution is 5.0.9. Its Python module exposes the string 5.0.7 and the native library reports API 5.0. The final audit verified that the loaded binding and native library match the hash-verified wheel. The decoder selects x86-64 and Intel syntax explicitly and disables skip-data. The worker has a read-only verified snapshot descriptor and rechecks size and SHA-256 before reading the selected slices. The parent rechecks the snapshot digest and inode after processing. The existing 32 MiB snapshot, 30-second worker, 1 MiB worker output, and 512 MiB address-space ceilings apply. Smaller file, job and report budgets constrain the work. The GNU reference collector uses a deadline of at most 10 seconds and a combined stdout/stderr cap of at most 1 MiB. Subprocess controls supplement the isolated analysis VM.

A range must contain at least one byte and may contain at most 4,096 bytes. The per-range instruction limit is 256. At most 64 authorized ranges enter a batch, ordered by address. The effective global instruction counter is shared across ranges. The decoder stops at the first undecodable byte or when it reaches the active instruction budget. The parent's validation checks that each instruction's address is contiguous and that its size is positive and within both the architectural maximum and the requested span. It reads each bounded range from the verified descriptor and requires every reported instruction encoding to match its snapshot slice before retaining it.

The existing `analysis-v1` schema remains unchanged. The overall result stays `PARTIAL` and preserves metadata and static features. `extensions["binarylab.disassembly"]` records the engine version, limits, counts, unavailable range IDs and verified range observations. Each range has a stable identity, provenance, authorization kind, requested and decoded ends, file offset, decoded and requested byte counts, and its first undecoded address when applicable. The end addresses are exclusive. The reason distinguishes per-range or global instruction exhaustion from `UNDECODABLE_OR_TRUNCATED`. A worker or validation failure raises a controlled error. A valid fixture with no independently verified ranges returns `UNKNOWN`.

## Reproduce the reference comparison

```sh
python3 scripts/fixture.py verify
python3 -m scripts.verify_disassembly > workspace/disassembly-part07-final.json
```

The verifier checks ELF symbol addresses and lengths with GNU `nm -S --defined-only` and compares addresses, instruction sizes, encoded bytes and normalized mnemonics with range-limited GNU `objdump`. Normalization lowercases mnemonic text and canonicalizes the `retq`, `sal` and `movabs` aliases to `ret`, `shl` and `mov` respectively. The comparison requires complete decoding of each eligible fixture range. Stripped and inlined symbols stay unavailable when independent boundaries are missing. The comparison is supplementary to the deferred Ghidra comparison. [Measured Part 07 evidence](../development/part-07.md)
