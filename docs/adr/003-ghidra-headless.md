# ADR 003 · Ghidra headless analysis and export

**Status:** Part 01 design decision.

## Context

Batch static analysis needs reproducible function, block, and cross-reference candidates from inputs with missing or stripped symbols.

## Decision and rationale

Use Ghidra headless on an approved snapshot in a temporary, job-specific project. A repository-owned export script will emit structured, versioned records suitable for repeatable batch runs.

## Alternatives

Interactive Ghidra is harder to automate. Custom function inference from decoded instructions requires substantial implementation and measurement.

## Consequences and limitations

Confirm the Ghidra and JDK combination against official releases and a smoke test. Bound JVM runtime, output, and child processes, and validate exports. Decompiler inference, optimized functions, and indirect references can remain uncertain. Record partial coverage and reject incomplete or invalid raw exports.
