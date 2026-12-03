# Bounded Ghidra headless analysis

Use the locked Linux toolchain and the approved fixture manifest. Install Ghidra 12.2 and Eclipse Temurin JDK 25.0.5.1+2 from the verified artifacts recorded in [the tool lock](../../tools.lock.json). Provision their directories as trusted operator settings. The adapter accepts approved ingestion evidence and those toolchain directories.

```python
from pathlib import Path

from src.binarylab.adapters.ghidra_process import GhidraToolchain
from src.binarylab.config import load_config
from src.binarylab.ghidra import analyze_snapshot
from src.binarylab.ingest import ingest_fixture

root = Path.cwd()
config = load_config(root / "configs/default.toml")
toolchain = GhidraToolchain(Path("/opt/approved-ghidra"), Path("/opt/approved-jdk"))
evidence = ingest_fixture("score-elf-o0", repository=root, config=config)
document = analyze_snapshot(evidence, repository=root, config=config, toolchain=toolchain)
```

## Execution and limits

The adapter rechecks authorization, configuration, file size and SHA-256 through the accepted snapshot contract. It creates a unique private directory, copies the approved bytes into an exclusively created, read-only file, and verifies the copy. Only the reviewed `ExportFunctions.java` is copied to the job's script path. The copy is opened exclusively, and source and export reads reject symbolic links. An export must be a current-user regular file with one link. Ghidra receives a fixed loader for the independently preflighted format. The original and copied snapshot contents and inode identities are verified after processing.

The default ELF command uses the following argument structure. Job paths and ranges are supplied by the adapter.

```text
prlimit --as=4294967296 --fsize=67108864 --core=0 --cpu=360 --
  analyzeHeadless JOB/project analysis -import JOB/verified-input -loader ElfLoader
  -scriptPath JOB/scripts -analysisTimeoutPerFile 120 -max-cpu 2
  -postScript ExportFunctions.java JOB/export.jsonl 5000 INSTRUCTION_LIMIT 4194304 [OFFSET:SIZE ...]
```

The outer deadline is the lesser of the configured job timeout and 180 seconds. The internal timeout is at most 120 seconds and is reduced for smaller jobs. The CPU option is capped at two and reduced according to the available affinity and readable cgroup CPU budget. JVM heap is capped at 768 MiB. A Linux `RLIMIT_AS` of 4 GiB accommodates JVM virtual reservations while bounding process address space. Linux also bounds CPU time and individual files and disables core dumps. The project guard checks a 256 MiB aggregate budget and a 4,096-entry ceiling while collecting output. The monitor samples at intervals of up to 100 ms while waiting. Detected overruns abort the job. The project remains present for the final check after residual group processes are stopped, then the private directory is cleaned up. A writer can exceed the aggregate threshold between samples, and many files or brief allocations can exceed it by more than a single file's limit. There is no guaranteed aggregate overshoot bound without a filesystem quota. The combined stdout and stderr cap is 1 MiB, and JSONL has a 4 MiB production and read limit. Smaller report limits apply. Errors terminate the process group and reap the launcher. The project and raw logs stay out of the returned report.

The heap is one part of the JVM's memory usage. RLIMIT_AS applies per process. The analyzer CPU option limits Ghidra's concurrency and the CPU-time limit bounds process CPU time. A per-job quota requires a separate control. The operator's approved offline Ubuntu VM remains the system isolation boundary. [Deferred runtime validation](../deferred-runtime-validation.md)

## Evidence and completion

The Java exporter emits versioned JSONL with a header, ordered function and selected instruction records, and an explicit completion footer with counts. Individual records are capped at 64 KiB. Only the program's default ram space and the EXTERNAL space are supported. A function body has at most 128 ranges. Omitted bodies require the footer to declare limited coverage. A timeout record, malformed evidence, missing footer, inconsistent count, process error, or changed snapshot prevents a report. A deliberate function, range-list or instruction limit can produce a finalized partial export. Each reported function preserves its original address and address space, body ranges, observed body address count, external and thunk flags, symbol source, and candidate or unresolved status. The body is modeled as a list of ranges. External and unmapped observations remain in the extension with nullable normalized fields.

Executable mappings tie Ghidra's original file offsets to independently checked ELF load segments or PE sections. These anchors derive the translation to `elf_link_va` or `pe_rva`. Ghidra's raw program address and image base remain separate in the extension. Runtime addresses remain unknown. Resolved candidates use the existing schema's `functions` field. The complete document retains the metadata, static-feature and Capstone extensions and stays `PARTIAL`.

Instruction export remains bounded to the independently verified Part 07 byte ranges. The comparison retains matched, missing, extra, and divergent observations by normalized address, size, encoding, and mnemonic. It lowercases mnemonics and explicitly normalizes `retq`, `sal`, `movabs`, and `setnz` to `ret`, `shl`, `mov`, and `setne` respectively. The measured difference was the equivalent `setnz` and `setne` spelling in O0. A differing size, encoding, address, or unrecognized mnemonic remains a discrepancy.

## Reproduce

```sh
python3 scripts/fixture.py verify
python3 -m scripts.verify_ghidra --ghidra-home "$GHIDRA_HOME" --java-home "$JAVA_HOME" \
  > workspace/ghidra-part08-delivery.json
```

The summary and per-fixture JSON stay in the ignored workspace. The verifier uses the same snapshot for GNU `nm -S --defined-only` and checks all known O0 entries. [Measured Part 08 evidence](../development/part-08.md)
