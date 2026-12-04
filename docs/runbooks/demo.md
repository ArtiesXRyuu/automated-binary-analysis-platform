# Demonstrate the source candidate

Start with verified tools and the approved fixture manifest. Run `binarylab doctor` and `binarylab fixtures list`. Show the project-owned source digest, GCC flags and O0/O2 binary identities from the generated build records in the private workspace.

```sh
binarylab analyze --fixture-id score-elf-o0 --profile full
binarylab analyze --fixture-id score-elf-o2 --profile full
binarylab show --run-id "$run_id"
binarylab export --run-id "$run_id" --format json
binarylab report --run-id "$run_id" --format html
binarylab serve --host 127.0.0.1 --port 8765
```

A completed PARTIAL analysis returns exit 5. Use the run UUID to inspect the verified SQLite result and its manifest. In the report identify ELF link-time virtual addresses and file offsets, show independently checked metadata, the bounded Capstone listing, Ghidra function discoveries, CFG and call-graph edges, and the feature payload. Discuss optimization effects as observations on the individual builds. For example, compare function sizes, selected instruction counts and entries while keeping uncertainty and build-specific identities visible.

Request `GET /v1/runs/{run_id}` from loopback and compare the response identities with the CLI. An unknown UUID returns 404, and corrupt publication is refused. End the local server after the demonstration. The reproducible campaign in [clean installation](clean-installation.md) verifies JSON and HTML output hashes and inspects the actual loopback listener.

Run `python -m scripts.release_demo --cli "$(command -v binarylab)"` for a mismatch demonstration. It copies an approved fixture into a separate private root and changes only the copy's manifest digest. The ingest reason is HASH_MISMATCH. The CLI records a REJECTED submission with INPUT_REJECTED and exit 3, and the result store has no publication for it.

Close with actual test results, the historical benchmark, remaining runtime gates and the owner approval decision. [Troubleshooting](troubleshooting.md) · [Technical handover](../technical-handover.md)
