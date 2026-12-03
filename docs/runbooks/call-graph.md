# Static call graph and selected cross-references

Use the locked Linux environment and manifest-approved educational fixtures. The adapter accepts the same verified ingestion evidence and trusted Ghidra/JDK settings as the [headless function adapter](ghidra.md).

```python
from src.binarylab.call_graph import analyze_snapshot, render_graph

document = analyze_snapshot(evidence, repository=root, config=config, toolchain=toolchain)
graph = document["extensions"]["binarylab.call_graph"]
view = render_graph(graph)
```

The reviewed Java exporter uses the same program and listing traversal for functions, blocks and selected references. Version 3 adds reference rows to version 2's CFG block stream. Version 1 remains the standalone function contract and version 2 remains the standalone CFG contract. A counted completion footer reconciles the combined stream. Keep data, jump and unknown references in `xrefs`. Calls also carry their xref ID in the extension.

## Identity and validation

Existing core function IDs are preserved. An additional binary-scoped function ID hashes the snapshot SHA-256 identity, raw address space and function entry. A call site hashes the binary identity, caller and raw instruction address. Reference identity also covers the original observation fields, including operand index, reference type and raw target. Call ID derives separately from its reference. Ordering is by instruction address, owner ID and record ID. Exact repeats collapse, while distinct sites or distinct references at one site are retained.

Sources must belong to their reported function and CFG block. Normalized sources need executable file backing and matching snapshot bytes. Raw targets are mapped only where the loader's file backing agrees with an independent ELF or PE layout. Unsupported spaces, virtual or unmapped locations and external targets have no synthesized core file offset.

A call requires a Ghidra call instruction and flow evidence. The parent checks complete x86-64 call encodings. Overlapping instruction observations and contradictory missing-target and concrete call references at one site fail validation. An internal direct callee additionally requires a matching x86-64 relative call and a verified function entry. Inferred calls on thunk `JMP` instructions remain jump references. A verified direct call to a thunk preserves that function's ID. True external references can include engine-observed library and symbol fields. An indirect candidate, unresolved call or external call has no internal callee ID. Candidate addresses and their mapping status stay in the extension. Runtime dispatch and references without target evidence remain unresolved.

## Metrics and limits

NetworkX 3.7 counts resolved internal caller/callee pairs and recursion self-edges. Individual observations, distinct site identities, direct resolution counts, external calls, unresolved calls and xref categories are separate counters. The renderer emits escaped structured data for at most 200 observed function nodes, then returns a summary. Renderer errors occur after evidence validation.

Selected comparisons and the CFG listing share the configured instruction budget. CFG edges and version 3 reference rows share the existing edge budget. Each reference observation consumes one shared slot, including a call that also appears in the core xrefs projection. Inspected references are processed incrementally. Java caps apply at 5,000 functions, 20,000 blocks, 50,000 combined edge and reference rows, and 100,000 selected and listing instructions. Lower configured limits apply. The fixed process runner retains the 4 MiB stream and 64 KiB record ceilings and validates completion and snapshot identity. Partial publication on an explicit budget cutoff requires a valid footer. Timeout, invalid transport and oversized final evidence fail publication. Process-group cleanup, per-process limits and sampled workspace limits apply as documented in the [Ghidra runbook](ghidra.md). The isolated VM controls remain a separate dependency.

## Reproduce

```sh
python3 scripts/fixture.py verify
python3 -m scripts.verify_call_graph --ghidra-home "$GHIDRA_HOME" --java-home "$JAVA_HOME" \
  > workspace/part10-verification.json
```

The verifier reads the three original approved ELF snapshots. It compiles the fixed, SHA-256-allowlisted `fixtures/src/call_graph.c` source in a temporary private workspace and maps the temporary debug root to `.`, and records the compiler version, flags, size and hash in a separate manifest using the existing manifest schema. The original Part 02 manifest and sources are independent of this fixture. GNU `nm` and `objdump` read verified snapshot descriptors. Reports and build logs stay in the ignored workspace. See the measured build and graphs in the [Part 10 development record](../development/part-10.md).
