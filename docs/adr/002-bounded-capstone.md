# ADR 002 · Bounded decoding with Capstone

**Status:** Part 01 design decision.

## Context

Instruction decoding may receive offsets outside the file or memory-only ranges unless ingestion validates the spans.

## Decision and rationale

Use Capstone only on executable, file-backed spans approved by the checked reader. Enforce byte, instruction, and time budgets. Record the address space, engine, and reason for any interruption.

## Alternatives

A full-file linear sweep decodes data as instructions. Parsing objdump output couples the adapter to a text format. A custom decoder increases implementation and maintenance costs.

## Consequences and limitations

Restrict input to its validated span and capture partial coverage. Decoded bytes alone do not establish that the bytes are code or the CFG is complete. Overlapping mappings require separate checks.
