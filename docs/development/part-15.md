# Part 15 · Final source candidate and handover

## Scope

The private release branch starts at `400b6409c97babef94e9167dc2857fdde6404e00`, the merge of PR #14. The baseline includes GitHub Actions run 47274638201, 303 passing tests, 87.86% Python line coverage and 78.83% branch coverage. Part 14 benchmark evidence is retained as historical evidence. The final candidate uses the same analysis configuration and engine behavior.

## Security review

Checked the manifest authorization boundary and descriptor-relative no-follow intake, snapshot verification, native overflow guards, bounded PE and ELF parsing, worker tool allowlists, publication integrity and SQLite ownership checks. Reviewed timeout cleanup, graph reference and feature provenance checks, loopback Host handling, read-only operations, and HTML escaping and CSP. Reviewed the locked toolchain, workflow pins, advisory query, license and secret checks. Application budgets, rlimits and sampled memory observations remain separate from the required VM isolation evidence.

The clean reporting verifier now compares historical feature payloads only when the recorded binary and configuration SHA-256 values both match. The normal baseline verifier still requires the accepted payloads. This addresses legitimate clean ELF rebuild identity changes without weakening comparisons for matching identities. The release tool rejects non-source and private artifact paths, archive links, path escapes, duplicate members, source bytes that differ from Git, and active HTML content in the exported samples.

The checkout action's inherited Node.js warning and the HTTPX TestClient warning remain recorded. The final supported checks verify the existing pinned versions. No warning-driven dependency upgrade or licensing decision was added.

## Final evidence

Use the machine-readable quality summary and campaign outputs from the [clean installation guide](../runbooks/clean-installation.md) and the manifest and checksum files from the [release runbook](../runbooks/release.md) for the exact source commit that was tested. These records distinguish final test executions, fresh ELF builds, matching historical payload comparisons, sampled benchmarking and unexecuted Windows and VM checks.

The source candidate stays private. The [technical handover](../technical-handover.md) describes the operational boundary. The [demo](../runbooks/demo.md) includes a controlled mismatch and the [troubleshooting guide](../runbooks/troubleshooting.md) covers diagnosis and recovery. Owner approval and the stable runtime gates remain outstanding.
