# ADR 008 · SQLite job and evidence index

**Status:** Part 01 design decision.

## Context

A local application needs a transactional index for job claims, state transitions, and published evidence.

## Decision and rationale

Use SQLite for job state, attempt ID, binary and configuration digests, and the published package reference. Keep raw inputs and large evidence packages in the filesystem. SQLite provides local transactions without a separate service.

## Alternatives

A JSON index makes atomic claims and integrity harder. PostgreSQL adds a service. Keeping the evidence as SQLite BLOBs increases operational costs.

## Consequences and limitations

Later parts will verify foreign keys and atomic claims. The SQLite transaction and filesystem rename are separate operations. A reconciler compares package visibility and job index state. Benchmark multi-writer limits.
