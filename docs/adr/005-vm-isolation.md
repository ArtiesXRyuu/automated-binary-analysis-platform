# ADR 005 · VM as the primary trust boundary

**Status:** Part 01 design decision.

## Context

Even approved educational binaries can expose defects in native parsers, the JVM, or converters.

## Decision and rationale

Run workers in a VM with networking, personal directories, host mounts, shared clipboard, Docker socket, and credentials unavailable. Provide a job-specific read-only input and a separate work directory. The VM isolates the worker from the host.

## Alternatives

Direct host processes and containers share the host kernel. A remote analysis service adds transfer and retention boundaries.

## Consequences and limitations

Use containers for additional quotas or process control where appropriate. VM configuration, snapshots, and egress require verification. Hypervisor and misconfiguration risks remain. Later parts will establish runtime isolation evidence.
