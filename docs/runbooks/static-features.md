# Static features

Use the locked Linux environment and operator-approved fixture manifest. The Python entry point accepts a fixture ID or ingestion evidence. The adapter runs existing structural metadata checks, then uses a dedicated LIEF 0.17.6 feature worker. The standalone metadata adapters retain their original behaviour.

```python
from pathlib import Path

from src.binarylab.config import load_config
from src.binarylab.features import analyze_fixture

root = Path.cwd()
config = load_config(root / "configs/default.toml")
result = analyze_fixture("score-elf-o0", repository=root, config=config)
```

## Linkage observations

| Format | Library | Import | Export |
| --- | --- | --- | --- |
| PE64 | Imported DLL | Named or ordinal import from the observed import descriptor | Named or ordinal export from the export table |
| ELF64 | `DT_NEEDED` | Undefined dynamic symbol under the eligibility rules below | Defined dynamic symbol under the same eligibility rules |

ELF symbol eligibility requires global, weak or GNU unique binding, default or protected visibility, and NOTYPE, OBJECT, FUNC, TLS or GNU IFUNC type. The null symbol is excluded. The extension preserves binding, visibility, type, section index and observed version information. Symbol library fields are null. `DT_NEEDED` represents declared static dependencies. Library resolution is outside the analysis boundary.

The PE extension details retain ordinals and forward target fields separately from the exported name. Delay-load imports are unsupported. A declared delay-import directory produces `UNSUPPORTED` and a limitation. Absence of the directory produces `NOT_OBSERVED`. An ordinal-only observation uses a null symbol and a numeric ordinal. An attempted name that is missing or unavailable has a separate name status.

Linkage records preserve case, including DLL name case. They sort by a canonical serialization of their details. Exact identifiable duplicates collapse after the observed count is recorded. ELF dynamic symbols preserve their table index and PE imports preserve their zero-based position in LIEF's observed import-entry sequence. PE exports preserve their ordinal. These details keep separate symbol records with the same display name distinct. Records with unavailable name data retain their multiplicity. Known escaped names use reversible escapes, so a literal escape sequence stays distinct from the character it represents. Unicode, controls and backslashes are escaped to printable ASCII. The collector checks the worker's name representation for canonical encoding before publishing it. Invalid UTF-8, missing names and names over 256 UTF-8 bytes use null with a status. The LIEF binding can truncate or omit malformed names before reporting them. The evidence records this acquisition limitation. PE tables with observations are marked partial because LIEF can silently omit entries. ELF symbol coverage is also reduced if the reported table count disagrees with the section declaration, or if a sectionless image cannot establish table coverage.

The worker examines at most 2,048 records in parser order, including nonmatching entries. A cutoff yields partial counts. An empty observed collection is represented by an empty array and a zero count where coverage is complete. An unknown count is null. Core linkage records use `dependencies`. The Part 06 extension assigns each detail record the corresponding array index.

## Permissions, entropy and markers

PE permissions use the section memory flags. ELF section flags report read for allocated sections and write or execute where declared. Non-allocated sections have an empty permission list. ELF program-header permissions use the declared R/W/X flags. These observations describe headers.

Entropy uses byte frequencies over a checked nonempty file span. The PE span covers the full physical raw section, including padding, with uninitialized-data sections excluded. PE RVA mappings can cover fewer bytes. ELF NULL and NOBITS sections have no sample. Empty, unavailable and budget-excluded spans report null entropy with zero sample bytes and a reason. The aggregate entropy budget is the verified file size, even when section spans overlap. The output range is 0–8 bits per byte. Entropy is a distribution measurement.

The marker pass examines the entire verified snapshot using two fixed case-sensitive ASCII byte sequences, `BINARYLAB_DEMO_V1` and `SCORE_FIXTURE`. Matching is exact and non-overlapping per marker. Adjacent full occurrences count separately and a truncated marker does not count. One bounded in-memory snapshot covers boundaries within the file. No general strings output is produced.

## Worker and evidence

The feature adapter rechecks manifest approval, the configuration hash and the snapshot size and digest. It preserves a verified read-only descriptor across processing and checks canonical snapshot integrity and inode identity again afterward. The worker verifies size and SHA-256 before loading LIEF, inherits only the snapshot input and controlled output descriptors, and runs in a private directory with a minimal environment. The shared limits are 32 MiB transport, 30 seconds, 1 MiB worker output and 512 MiB address space. Lower configured file, deadline and report limits apply. Linux resource controls and bounded process cleanup supplement the offline VM requirement.

The result preserves `extensions["binarylab.pe"]` or `extensions["binarylab.elf"]` and validates offline against the existing analysis schema. `features` carries values, subject IDs, status and provenance. The paired metadata in `extensions["binarylab.static_features"]` stores engine version, scope, counts and sampling details. Per-feature status can be `COMPLETE`, `PARTIAL` or `UNKNOWN`. The whole result remains `PARTIAL` with `STATIC_FEATURES_ONLY`. Running either standalone metadata adapter continues to produce `METADATA_ONLY` evidence.

## Independent comparison

```sh
python3 scripts/fixture.py verify
python3 -m scripts.verify_static_features > workspace/static-features-part06-final.json
```

The verifier runs GNU `readelf` on the same verified descriptors, compares linkage, section and segment permissions, and checks entropy and marker counts independently. Each reference-tool invocation has a 10-second deadline and shares a 1 MiB cap across stdout and stderr. It uses the bounded subprocess collector to close pipes and terminate and reap the child on errors. The generated reference record stays in the ignored workspace. [Verification results](../development/part-06.md)
