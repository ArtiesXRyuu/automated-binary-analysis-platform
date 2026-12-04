# Troubleshooting

| Symptom | Checks and next action |
| --- | --- |
| UNSUPPORTED_FORMAT | Inspect magic, class, byte order and machine. Return to a supported, approved ELF64 or PE32+ build. |
| HASH_MISMATCH | Compare the approved manifest, build provenance, file size and SHA-256. Rebuild and register only the approved source. |
| Metadata parsing failed | Inspect checked header ranges and the sanitized worker reason. Retain the rejected input privately for analysis without changing its bytes. |
| Ghidra/JDK will not start | Run doctor and compare archive hashes and versions against the lock. Check the installed reviewed script and Java release metadata. |
| Function missing or uncertain | Check symbol visibility, optimization, checked ranges and each candidate's provenance. Keep UNKNOWN observations visible. |
| Incomplete CFG | Inspect indirect transfers, reference evidence and budget limits. Preserve PARTIAL state. |
| Worker timeout or RSS failure | Record the terminal reason. Diagnose local scheduling and memory limits before attempting a new run. Keep the existing production limits and one-worker policy. |
| API 404 or corrupt result | Check the exact canonical run UUID, committed SQLite row and manifest via the verified reader. Reconcile from a trusted operator workspace if recovery is required. |
| Oversized graph | Use the bounded HTML summary and verified JSON within the artifact budget. Keep the 200-node display limit. |

Use the documented [job-store recovery procedure](job-store.md) after an interruption. Wait for confirmed worker cleanup before reconciliation. Keep quarantined evidence private. Submit a new attempt with its own UUID after correcting the cause. [Known limitations](../../known-limitations.md)
