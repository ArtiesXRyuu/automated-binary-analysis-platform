# Export versioned function features

Use the locked environment and manifest-approved snapshots. The exporter consumes serialized output from the accepted Part 10 call-graph adapter and the same ingestion evidence. It validates the earlier analysis schema, run and binary identity, configuration hash, engine versions, checked file mappings, source instruction bytes, and graph and site references. Supply reports from the trusted analysis pipeline. Structural validation and snapshot binding do not authenticate a third-party engine report.

```python
import json

from src.binarylab.call_graph import analyze_snapshot
from src.binarylab.function_features import export_features, read_diffing_input, read_forensics_input

analysis = analyze_snapshot(evidence, repository=root, config=config, toolchain=toolchain)
feature_bytes = export_features(json.dumps(analysis).encode(), evidence, repository=root, config=config)
functions = read_diffing_input(feature_bytes)["functions"]
static_module = read_forensics_input(feature_bytes)["module"]
```

The transformation reuses the accepted analysis and produces complete JSON bytes after validation. The effective function, block, shared edge, instruction and report limits remain bounded. Readers also enforce the payload's cumulative declared limits and their own byte ceiling. They check explicit coverage spans, executable file-backed mappings and both function identity bindings. A bounded producer rejects oversized or invalid evidence before publication. The feature document is separate from the accepted analysis document and static-feature schema fields.

Reproduce the local campaign in the locked Linux environment.

```sh
python3 scripts/fixture.py verify
python3 -m scripts.verify_function_features --ghidra-home "$GHIDRA_HOME" --java-home "$JAVA_HOME" \
  > workspace/part11-verification.json
```

The verifier checks the three approved score ELFs and builds the approved Part 10 control privately with its source hash and manifest workflow. GNU objdump verifies instruction boundaries, bytes and mnemonics. GNU readelf independently checks build IDs. One extra O0 run checks payload digest reproducibility across run IDs. Per-fixture feature exports and build logs stay in the ignored workspace. [Version and consumer contract](../contracts/function-features-v1.md)
