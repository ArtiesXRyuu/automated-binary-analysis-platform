# Approved fixture ingestion

Use the locked Linux development environment and verify the reviewed Part 02 records before ingestion. The internal Python entry point accepts a fixture ID. The repository root and effective configuration are operator-owned inputs. The manifest location is fixed at `workspace/fixtures/manifest-part02.json`. Keep the checkout, its ancestors and the workspace under trusted ownership. An approval reference and matching artifact digest establish consistency with that reviewed manifest. Authorization and source-to-binary provenance still depend on the Part 02 review.

```sh
python3 scripts/fixture.py verify
python3 - <<'PY'
from pathlib import Path
from src.binarylab.config import load_config
from src.binarylab.ingest import ingest_fixture, verify_snapshot

root = Path.cwd()
config = load_config(root / "configs/default.toml")
evidence = ingest_fixture("score-elf-o0", repository=root, config=config)
verify_snapshot(evidence, repository=root, config=config)
print(evidence.fixture_id, evidence.run_id, evidence.binary_id, evidence.size_bytes)
PY
```

## Trust boundary and limits

The schema and manifest must be trusted regular files. Both are limited to 1 MiB before parsing and while reading. The loader rejects duplicate JSON keys, duplicate IDs, invalid approval and build metadata, inconsistent format and platform, and paths outside the fixture and source roots. Its schema resolver cannot fetch external references. The declared format and architecture remain unverified by ingestion. The verified fields remain unknown until later metadata checks.

Linux walks directories relative to open descriptors with `O_DIRECTORY` and `O_NOFOLLOW`. It pins the final component using `O_PATH | O_NOFOLLOW`, checks the pinned inode type, then obtains a readable descriptor for that inode through the kernel's `/proc/self/fd` interface. A second `fstat` checks identity and file type. The input path is never reopened by name. This avoids activating a FIFO or device during type inspection. The implementation requires a trusted procfs, descriptor-relative operations, directory fsync, and same-filesystem hard links. It fails closed when the Linux filesystem contract cannot be met. The repository root and traversed repository directories must be owned by the effective user or root and must have no group or other write permission. The operator must also protect their absolute ancestors and keep other writers, including same-UID processes, out of the active job workspace. Windows secure open remains deferred. [Deferred validation](../deferred-runtime-validation.md)

The default byte limit is a 16 MiB configuration policy. The 1 MiB manifest and schema ceiling and the 64 KiB read chunk size are fixed implementation bounds. Reads consume at most one sentinel byte past the relevant limit to detect overflow. Initial size checks are followed by actual streaming enforcement in chunks of at most 64 KiB. One read descriptor supplies the bytes and SHA-256. Early EOF, size or source timestamp changes, and digest mismatch prevent publication. Ingestion never writes to the source. A read can update access time.

## Snapshot publication and identity

A UUIDv4 identifies each attempt. Ingestion exclusively creates a `0700` job directory and a pending file, flushes the validated bytes, sets mode `0400`, and fsyncs the file. It atomically links the completed file to `snapshot.bin` under the same job directory without replacing an existing file. It removes the pending name and syncs the directory before returning evidence. Consumers must wait for successful return and use only that snapshot. Failure cleanup removes only names created by the attempt and never recursively removes unrelated contents. A crash or filesystem failure can leave local orphaned job entries. A cleanup failure adds a fixed diagnostic to the rejection. Use the attempt ID for local inspection. Consumers must treat an orphan as unpublished even if it contains a complete file. Directory durability depends on filesystem and storage semantics. Mode bits do not protect evidence from privileged or same-owner processes.

Evidence contains the run ID, `sha256:<digest>` binary ID, effective config SHA-256, fixture ID, measured size, and declared metadata. Different attempts can share a binary ID. A different config changes the config digest and the new attempt still gets a distinct run ID. Rejection returns a stable `IngestError.code` and attempt ID without a binary identity or host path. `verify_snapshot` opens the canonical run path and checks the canonical identities, matching effective configuration, private permissions, size, stream budget and digest again. It never uses the source file for this check. The internal path is passed only to trusted orchestration. The result does not constitute a completed analysis record.

## Native boundary

The C++17 checked reader accepts a caller-owned seekable, read-only stream over a verified snapshot, declared verified size, byte budget and bounded caller-owned output buffer. Keep the verified stream and buffer alive for the reader. Validate offsets and lengths with subtraction before narrowing to `size_t`, stream offsets and stream sizes. The reader allocates no output buffer. Short reads can write a prefix, which the caller must discard when the request fails. `MZ` and ELF magic are preliminary signatures only.

The future versioned JSON/CLI transport should pass the verified snapshot identity, measured size and bounded offset/length request to a read-only native process and return either success with the exact byte count or a stable failure identifier. Python owns process lifetime, deadlines, and cleanup. Keep format and architecture claims separate from signature results. Part 03 exercises the native library through CTest and does not expose a public CLI.
