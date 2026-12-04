# Threat model

Protected assets include the host, personal data, fixture sources, job snapshots, evidence integrity, and the report reader. Entry points include manifests, input paths, binary bytes, engine output, and report text. Approved fixtures may still be malformed or misleading. The controls below are design requirements. The Linux Part 03 ingestion and C++17 reader controls have development evidence. VM isolation and analysis runtime controls remain pending.

| Risk | Designed controls | Residual risk and verification |
| --- | --- | --- |
| Malformed parser inputs | Limit file size and runtime, check offsets and ranges for overflow, isolate parser processes, and terminate the process tree on timeout. | Parser and JVM defects remain possible. Test truncation, incorrect file classes, and span boundaries in later parts. |
| Path traversal and symlinks | Resolve manifest IDs under trusted roots. Open regular files with no-follow handling and hash them while copying from one descriptor to a job-private snapshot. Check Windows reparse points and ACLs separately. | Concurrent changes and platform differences require tests. Reject publication on size or digest mismatch. |
| HTML injection | Treat symbols and analysis text as untrusted. Use context-aware escaping, template autoescaping, CSP, and local static assets. Prohibit raw string rendering. | Exercise URL, attribute, and script contexts separately. |
| Sensitive information exposure | Use synthetic or explicitly authorized educational fixtures. Disable worker networking, host mounts, shared clipboard, and credential access. | Symbols and logs may contain sensitive data. Apply content and size checks to output channels. |
| Incorrect analysis claims | Record engine, version, stage, provenance, confidence, and limitations. Distinguish unknown from partial findings. Validate graph references. | Indirect branches, optimized functions, and conflicting engine findings can remain uncertain. |
| Resource exhaustion | Limit files, sections, functions, blocks, edges, instructions, logs, reports, and job runtime. Use VM CPU, memory, and disk quotas, worker limits, and controlled cleanup. | Define and test log and VM quotas in later runtime profiles. |

The worker receives its read-only snapshot, required tools, and its own writable directory. The VM is the primary boundary. Workers have no access to networking, personal directories, the host Docker socket, host mounts, or credentials. Containers may add resource controls. The target binary is never executed.

Check the size and contents of logs and engine outputs before they cross the VM boundary. Serve only verified, published evidence. Track publication and recovery checks in the [architecture](architecture.md) and [acceptance matrix](acceptance.md).


Part 03 verifies manifest approval and byte limits, uses descriptor-relative no-follow resolution, and binds source bytes and SHA-256 to the same readable descriptor. It rejects a foreign or changed snapshot at integrity verification. Atomic no-replace publication and private permissions are storage controls. Protect the trusted manifest and directory ancestors from untrusted writers, and expose the verified snapshot through the isolated runtime boundary before analysis. Windows reparse-point and ACL validation is deferred. [Ingestion trust assumptions](runbooks/safe-ingestion.md) · [Deferred validation](deferred-runtime-validation.md)

### Candidate integrity and the runtime boundary

Candidate archives are source-only and checked against the committed repository inventory. Report samples come from verified project-authored ELF results. The archive verifier rejects links, unexpected paths, active HTML content and digest mismatches. SHA-256 checks content integrity against recorded references. Trusting a publisher requires separate authentication.

Application byte and output limits, process rlimits, deadlines and sampled resource monitoring provide distinct controls. The process guardian performs lifecycle tracking and cleanup under the supported process model. VM isolation must be established independently through account, network, device and host integration checks. [Known limitations](../known-limitations.md)
