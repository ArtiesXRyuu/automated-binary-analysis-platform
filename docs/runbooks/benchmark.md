# Reproduce the static-analysis benchmark

Use the locked Linux x86-64 environment and archive-verified Ghidra 12.2 and Temurin 25.0.5.1+2 installations. Benchmark sources are owned by this repository. The compiler produces separate artifacts under a private workspace, and the run path never executes a target. The score and call-graph acceptance sources and evidence are unchanged.

```sh
python -m scripts.benchmark --ghidra-home "$BINARYLAB_GHIDRA_HOME" \
  --java-home "$BINARYLAB_JAVA_HOME"
```

The first line identifies the ignored campaign directory. The runner writes a schema-checked `benchmark.json` before analysis and atomically updates it after each completed attempt. The matrix has 25 positions. Each of arithmetic, conditional branching, looping, direct calls and recursion has GCC O0, GCC O2, stripped GCC O0, MSVC Od and MSVC O2 positions. The Linux campaign builds the first three and records each Windows position as BLOCKED. Closure requires a provisioned MSVC x64 environment, verified compiler and linker versions and exact flags, approved artifact hashes and independent executable mapping and symbol evidence. No synthetic PE stands in for those positions.

The builds use GCC with C17, no debug information, no compiler-ident string, a non-PIE image and no linker build ID. The exact relative compiler invocations, flags, artifact identities, and stripping commands appear in the campaign record. Binary identities may differ on another compiler or OS. Compare recorded source SHA-256, flags and versions before treating measurements as comparable.

## Function and graph reference policy

The reference is computed before the first analysis. A match is an exact, distinct binary-level entry address in ELF link-time VA. The universe is the executable, file-backed `.text` mapping corroborated by `readelf`. GNU `nm` supplies defined nonzero-sized text symbols, regardless of whether they represent project code, compiler helpers or startup routines. Inside the same universe, every confident distinct prediction competes for a match. Unmatched predictions count as false positives. Zero-sized symbol-only addresses and analyzer UNKNOWN candidates are counted as uncertain. Imports, external functions and other text sections are outside the universe. Thunks and helpers inside the universe follow the same entry/address rule. Equality of source-level names carries no score. O2 uses its own binary's symbols and address layout. Absence of an independently verifiable emitted function does not establish a missed source function.

Stripped truth carries forward from the corresponding O0 artifact only after checking that the `.text` virtual location, file offset, length, hash and executable load mapping match. The branch and loop CFG scores cover the independently disassembled O0 functions and their matched stripped copies. The reference partitions their instruction lists at verified direct branch targets, terminators and fallthrough leaders. Internal pairs are compared as basic-block start addresses. Unresolved branch targets, calls in the reference function and unverifiable ranges prevent a complete reference. Optimized CFG scores remain outside this narrow reference. The reference does not use Ghidra predictions. The measured analyzer status is retained for each scored graph.

Compute TP, FP and FN per build. Precision divides TP by TP plus FP, and recall divides TP by TP plus FN. F1 is the harmonic mean when its denominator exists. A zero denominator yields null. For aggregate results sum the counts over the first verified result for each built variant, then recompute the ratios. The observations share five source families and compiler choices. The aggregate describes this matrix.

## Performance protocol

Cold means the first invocation for a build in this campaign, with a fresh snapshot, run UUID, worker tree and Ghidra project. Three following runs are warm by sequence. Each still creates a fresh snapshot, UUID and process tree. OS caches remain under normal kernel control. Compare the first run separately and use only the three warm runs for the warm median. Measure from job submission through terminal state. Maximum wall duration and failure and timeout counts include all completed attempts. Interrupted campaigns preserve completed samples with unexecuted counts.

The guardian records the maximum sampled sum of descendant RSS. Shared pages can appear in several process RSS values, and peaks between samples can be missed. This is a point-sampled process-tree observation. Resource limits, engine-specific timeouts and production capacity remain inherited. Do not run the regression suite or concurrent Ghidra campaigns on the measurement runner. See the [CI runbook](quality-ci.md).
