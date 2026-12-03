# Bounded static control-flow graphs

Use the approved fixture manifest and the locked Ghidra 12.2, Temurin JDK 25.0.5.1+2 and NetworkX 3.7 environment. Follow the [headless runbook](ghidra.md) for trusted tool paths, snapshot handling and process limits. The CFG entry point accepts the same arguments as the function adapter.

```python
from src.binarylab.cfg import analyze_snapshot, render_graph

document = analyze_snapshot(evidence, repository=root, config=config, toolchain=toolchain)
cfg = document["extensions"]["binarylab.cfg"]
view = render_graph(cfg["graphs"][0]) if cfg["graphs"] else None
```

Run the development comparison without executing a fixture.

```sh
python3 scripts/fixture.py verify
python3 -m scripts.verify_cfg --ghidra-home "$GHIDRA_HOME" --java-home "$JAVA_HOME" \
  > workspace/cfg-part09.json
```

The verifier writes per-fixture evidence into the ignored workspace, checks O0 function entries with GNU `nm`, and checks block boundaries and selected transfers with GNU `objdump` on the verified snapshot. It verifies the snapshot again afterward. [Measured fixture results](../development/part-09.md)

## Export and validation

The fixed Java script adds one controlled `cfg:BLOCKS:EDGES:INSTRUCTIONS` argument when the CFG adapter calls the headless runner. It emits version 2 with the version 1 function and selected instruction records, followed by block and destination records and a counted footer. Standalone function analysis continues to use version 1. The same analysis project supplies both function and CFG identities. The exporter uses Ghidra `BasicBlockModel` and `CodeBlock.getDestinations(monitor)`. It also checks the reviewed instruction listing for return, terminal, explicit terminal trap and missing jump observations. A Ghidra call, including a call inferred from a thunk, stays a call observation. Computed jumps with incomplete target information and unsupported transfers leave graph coverage partial.

The adapter verifies source sites, address spaces, owner membership, full block ranges, destination references, and executable file backing. Each block ID combines the Part 08 function ID and raw Ghidra block entry. The extension keeps Ghidra addresses, evidence sites, references, normalized addresses, range lists, file offsets and provenance. Calls, returns, outgoing interprocedural transfers, external destinations, and exceptional or unsupported destinations are separate observations with no internal target ID. An unresolved branch, indirect transfer or unknown flow has a null target ID. Internal targets resolve only through the owning function's verified block entries. The validator rejects conflicting block-entry references and flow labels that disagree with the locked Ghidra flow types.

A block must intersect its owning function body. A block crossing the known function body keeps its original ranges and an explicit limitation. An executable mapping must independently verify a range before its normalized address and file offset are emitted. The core `cfgs` schema accepts one span per block. Only fully verified contiguous blocks are projected. Edges from omitted blocks stay in the extension, and projected edges to omitted blocks carry a null target. The extension distinguishes `COMPLETE`, `PARTIAL` and `UNAVAILABLE`. The core uses `PARTIAL` for unavailable or incomplete projections from normalized functions. External and unresolved function candidates never enter the core.

Blocks are ordered by raw address under their owner. Edge observations are ordered by source ID, evidence address, kind, target, reference and raw Ghidra flow type. Exact repeats on those fields collapse to one observation. The export count and duplicate count remain available. Where the core schema collapses different evidence sites onto the same source, target and kind, the extension retains the sites. Distinct kinds remain visible in structured evidence.

## Metrics and display

A NetworkX directed graph uses verified blocks and resolved edges within each function. The metric counts unique directed endpoint pairs, while the observed record count includes retained call, return and other flow observations. The extension records weak components, cycles and self-loops. Complexity requires complete coverage, a single supported entry, connected control flow reachable from that entry, and statically known returns reachable from every block. A temporary synthetic exit and its return edges give the normalized counts for `M = E - N + 2P`. The synthetic nodes and edges stay out of observed evidence. Complexity is null when the prerequisites are missing, when an observed transfer enters a secondary address from another function, or when a terminating call leaves the modeled flow. Distinct transfers that share endpoints stay in evidence, but complexity is unavailable because the endpoint-pair metric collapses those transfers. Static observations describe potential control flow and provide no execution or performance measurement.

The defaults cap the whole Ghidra export at 5,000 functions, 20,000 blocks, 50,000 edges and 100,000 instructions across CFG listing inspection and the selected comparison export. Lower configured values apply. Each block has at most 128 addresses in its entry list and 128 ranges. The reused process controls cap JSONL at 4 MiB and records at 64 KiB. A completed budget-limited export reports partial coverage. Timeout, an invalid footer, oversize output, reference validation failure, and snapshot changes prevent publication.

`render_graph` returns escaped labels and structured nodes and edges at up to 200 observed blocks. Above the threshold it returns a summary. The result is data for a text renderer. Binary-derived labels must be handled as text by any future consumer.

## Deferred cases

Optimized code, tail transfers, exception handling, and jump tables may leave unresolved or incomplete graphs. Stripped function identities are static candidates. The project still requires approved compiler-generated PE fixtures and offline Ubuntu runtime validation. [Deferred runtime register](../deferred-runtime-validation.md)
