# ADR 004 · C++17 reader and Python orchestration boundary

**Status:** Part 01 design decision.

## Context

Checked byte access and process orchestration expose different failure modes and need different tests.

## Decision and rationale

Use C++17 for checked spans, offsets, sizes, and bounded reads. Use Python for job lifecycle, adapter processes, evidence normalization, and publication. A narrow native interface makes boundary testing practical.

## Alternatives

A Python-only design has a single toolchain. A C++-only design uses a single type system. The mixed design keeps the native surface small while integrating the Python analysis ecosystem.

## Consequences and limitations

Specify sizes, offsets, and errors at the interface. Part 03 will select the binding method. C++17 still requires explicit memory-safety checks. The checked reader handles byte access, leaving format parsing to adapters.
