# Score fixture ground truth

The approved source has three named functions. By inspection, `classify(n)` maps negative inputs to -1, inputs of at least 10 to 2, and the remaining inputs to 1. `sum_small()` adds 0 through 3 for a result of 6. Source logic therefore implies that `main` returns 0. The target was never executed to establish this expectation.

| Variant | Observed hosted Debian reference data | Interpretation |
| --- | --- | --- |
| ELF O0 | `nm -n` has text symbols for `classify`, `sum_small`, and `main`. | These are symbol observations for one build. Use the recorded ELF headers and addresses as references for that artifact. |
| ELF O2 | `nm -n` also has the three named text symbols in the observed build. | Symbol presence does not establish whether calls were inlined, removed, or folded at particular sites. |
| ELF stripped | GNU nm reports no symbols in the ordinary symbol table. | Stripping removes symbol evidence. Function bodies and dynamic information may remain. |
| PE /Od and /O2 | Pending on Windows MSVC x64. | Treat the source-function list as an expectation. Verify PE headers and compiler/linker reference data. PDB files are separate. |

Binary-level truth is artifact-specific. Bind any future function-entry, span, or edge assertions to the exact binary SHA-256 and a reviewed independent reference. Source function counts do not establish binary function counts. The local compiler and read-only reference output stays in the generated build record. See the [build runbook](../../docs/runbooks/fixture-builds.md) and [Part 02 verification](../../docs/development/part-02.md).
