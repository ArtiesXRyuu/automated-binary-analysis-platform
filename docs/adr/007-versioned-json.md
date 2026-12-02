# ADR 007 · Versioned shared JSON evidence contract

**Status:** Part 01 draft contract.

## Context

Raw engine formats change across releases. Consumers need provenance, address-space identity, and analysis coverage.

## Decision and rationale

Use an Appendix A-based Draft 2020-12 schema plus cross-field checks. A closed core, namespaced extensions, and explicit unknown and partial semantics give the CLI, API, and reports a shared model.

## Alternatives

Raw engine output and unstructured JSON push change handling to consumers. A Protocol Buffers-only design adds tooling and makes text review harder.

## Consequences and limitations

The schema validates shape. Validate references, ranges, effective configuration, and provenance separately. Major releases may break compatibility, minor releases add compatible fields, and patch releases clarify or correct. Readers using the closed core check supported schema versions explicitly.
