# ADR 001 · LIEF for PE/ELF metadata

**Status:** Part 01 design decision.

## Context

PE32+ and ELF64 have different header, section, and segment structures. Both adapters need to emit a shared representation.

## Decision and rationale

Use LIEF for structural metadata. Separate PE and ELF adapters receive validated snapshots and normalize results into the common contract. A shared library reduces integration differences between formats.

## Alternatives

A dedicated library for each format increases dependency and adapter variation. A custom parser offers direct control over boundary checks but increases format coverage, maintenance, and regression costs.

## Consequences and limitations

Isolate parser calls and impose input and runtime limits. Validate headers and file-backed spans independently before use. Function discovery and address mapping require separate checks. Verify library versions and format support at runtime.
