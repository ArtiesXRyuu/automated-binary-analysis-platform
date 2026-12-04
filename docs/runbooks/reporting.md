# CLI and offline reporting

Install the project in the locked CPython 3.12 environment with the analysis and reporting extras. Follow the [toolchain setup](toolchain-setup.md) for the verified dependency install, then install the project with the locked build tooling. Run `binarylab` from the operator-owned workspace root that contains the approved fixture manifest and analysis schema. Set the operator environment variables `BINARYLAB_GHIDRA_HOME` and `BINARYLAB_JAVA_HOME` to the provisioned local installations before running `doctor` or `analyze`.

```sh
binarylab doctor
binarylab fixtures list
binarylab analyze --fixture-id score-elf-o0 --profile full
binarylab runs list --limit 25 --offset 0
binarylab show --run-id "$run_id"
binarylab export --run-id "$run_id" --format json > workspace/result.json
binarylab report --run-id "$run_id" --format html > workspace/result.html
binarylab serve --host 127.0.0.1 --port 8765
```

The tool writes exports to stdout. Use shell no-clobber mode if redirecting to a path that must not already exist. Each export reports the SHA-256 of its exact stdout bytes on stderr. The JSON envelope v1.0.0 contains the public run, result manifest, entire validated analysis document, and entire validated feature document. The manifest contains the hashes of the source artifact files. The stderr digest covers the wrapper and its final newline. The JSON export has no self-referencing hash. Its schema resolves its two evidence references against the repository-owned schemas without fetching those identifiers. Export fails when the complete envelope exceeds the job's effective report budget.

HTML summarizes tables, limits the combined graph view to 200 displayed nodes and presents address spaces alongside addresses. Data labels are escaped by Jinja2 and control characters have visible escapes. The offline CSP permits only the hash of a fixed inline stylesheet. It denies default, form, object and base access and permits no scripts or remote assets. HTML served over HTTP also carries the service security headers. Browser embedding restrictions use the HTTP `frame-ancestors` directive. Standalone file policy uses a meta CSP, which cannot enforce `frame-ancestors`. The report uses no network assets. HTML generation and its two-mebibyte presentation cap leave the committed source evidence unchanged.

`doctor` checks the tool and package versions, Linux capabilities, workspace permissions, manifest and any existing index. It does not start an analysis. The `full` profile uses the configured Part 12 defaults. `quick` reduces the whole-job limit to 90 seconds and caps functions at 128, instructions at 4,096, blocks at 1,024 and edges at 2,048. Both profiles honor lower defaults and use one active production worker. The CLI targets its own submitted UUID when claiming work. An occupied slot leaves that submission queued and yields contention rather than substituting another job.

| Exit | Meaning |
| --- | --- |
| 0 | Successfully completed read-only operation or SUCCESS analysis. Reading a verified PARTIAL result exits 0. |
| 2 | Invalid command, configuration, UUID, bind address or page. |
| 3 | Rejected input. A pre-ingestion rejection has a submission UUID and no binary identity. |
| 4 | Missing or incompatible prerequisite or an unsafe store. |
| 5 | Analysis completed with a verified PARTIAL result. |
| 6 | FAILED or TIMEOUT, unknown run, unavailable or corrupt result, export failure, or contention. |

The loopback API is documented in the [v1 contract](../contracts/local-api-v1.md). A machine-readable command emits only its JSON or HTML output on stdout. Diagnostics contain stable reason codes and output digests. The supported CLI passes approved fixture IDs and chooses between fixed analysis profiles.
