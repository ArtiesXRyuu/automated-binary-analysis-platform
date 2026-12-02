# ADR 006 · Immutable evidence and atomic publication

**Status:** Part 01 design decision.

## Context

Inputs can change during analysis. Readers can encounter partially written output or stale retry results.

## Decision and rationale

Copy from one descriptor to a job-private snapshot, verify its size and SHA-256, and keep it read-only during analysis. Validate the evidence in a same-filesystem staging directory and publish it atomically under its run ID without replacement. A retry gets a new run ID.

## Alternatives

Reading the source path directly introduces races. Publishing each file separately exposes incomplete packages. Storing the package as a database BLOB increases backup and access costs.

## Consequences and limitations

A digest supports identity and change detection. Authentication is separate. Atomic visibility depends on filesystem and crash-durability guarantees. Reconcile filesystem publication and SQLite state from the manifest after interruption.
