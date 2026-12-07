# Deferred runtime validation

Parts 02–05 source delivery have deferred runtime checks. The runtime checks in this register remain open until evidence is collected in the specified environments.

## A06 · Ubuntu VM isolation and resource allocation

**Status:** BLOCKED. The target Ubuntu guest was unavailable in the hosted Debian build environment. The Debian development and build evidence does not establish guest isolation.

**Required environment:** Ubuntu 24.04 LTS x86-64 on the user's hypervisor. Start with the Full profile of 4 vCPU, 8–12 GiB RAM, and 60 GiB disk with one worker.

**Procedure and evidence**

1. Provision the official guest with the [VM runbook](runbooks/vm-setup.md). Record the actual allocated CPU, RAM and disk from the hypervisor and capture the guest's OS and architecture, `nproc`, `free -h`, and `df -h /`.
2. Provision tools with temporary networking under a separate administrator account. Record the verified toolchain and baseline snapshot identifier. Sign in as the unprivileged analysis user and capture `id` and group membership.
3. Disable all guest NICs, host-folder sharing, shared clipboard and drag-and-drop. Record the hypervisor settings. From the analysis account record `ip -br link`, `ip -4 route`, `ip -6 route`, and a bounded DNS/HTTPS probe against an endpoint confirmed during provisioning. Record the expected absence of external routes and failed egress.
4. Record reviewed mount and credential-access checks. Verify absence of host mounts, credential mounts, and Docker sockets at `/var/run/docker.sock` and `/run/docker.sock`. Sanitize evidence before sharing.

**Dependencies and closure:** A06 is required for final analysis runtime acceptance. Close only after the actual allocation, account privileges, snapshot, host boundary, and disabled networking are all verified in the same guest configuration.

## A09 · Windows PE x64 fixture compilation

**Status:** BLOCKED. Neither an MSVC x64 environment nor an approved equivalent was available during Part 02.

**Required environment:** Windows x64 with the Visual Studio x64 developer environment, or a separately approved and identified equivalent. Run the documented MSVC workflow when using MSVC.

**Procedure and evidence**

1. Record the compiler identity, version, x64 target and platform. Start with a clean managed fixture output directory in a trusted checkout.
2. Run `python scripts/fixture.py build-pe` in the x64 Developer Command Prompt or use `scripts/build-pe.ps1` in Developer PowerShell. Capture the successful `/Od /Zi` and `/O2` compiler and linker commands. Keep raw logs, objects, and PDBs outside Git and keep PDBs separate from fixture inputs.
3. Capture dumpbin header evidence for AMD64 and PE32+. Record the approved source SHA-256, each binary SHA-256, file size, and compiler exit status.
4. Provision verified Windows schema dependencies. Run `python scripts/fixture.py manifest` and `python scripts/fixture.py verify`. Review source expectations and actual symbol and debug evidence separately and retain sanitized results. Never execute the fixtures. [Fixture runbook](runbooks/fixture-builds.md#windows-pe32-x64)

**Dependencies and closure:** PE-specific runtime checks in later parts depend on real PE fixtures. Close A09 only after both requested variants, or approved equivalents with separate provenance, have measured x64 format, successful compiler logs, matching digests and sizes, and verified manifest and ground-truth records.

## Conditional Part 03 source prerequisites

After user approval, Part 03 source development can use the approved ELF fixtures from the Part 02 driver and synthetic contract-test inputs. Platform-independent reader and fixture-integrity tests can be developed and run on Linux using the verified ELF manifest. Windows reparse-point and ACL behavior requires a Windows environment. PE-specific runtime acceptance requires A09 evidence, and actual VM isolation remains mandatory for final runtime acceptance. Conditional source progression does not waive any criterion. Part 03's Linux results are recorded in the [development report](development/part-03.md).

## A12 · Windows reparse-point and ACL validation

**Status:** BLOCKED for Windows. Linux traversal, direct and intermediate symlink rejection, and non-regular input handling passed in the recorded hosted Debian environment. The Windows branch currently fails closed before filesystem access. A mocked platform guard does not validate Windows filesystem behavior.

**Required environment:** Windows x64 with an operator-controlled NTFS fixture and job root. Use project-authored synthetic or approved fixture data. Exercise the UNC, drive-relative, device-name, alternate-stream and reparse-path policy against that environment.

**Procedure and evidence**

1. Add and independently review a Windows handle-based adapter. Validate each directory and file component without following reparse points. Inspect opened handles, type, file identity, and reparse tags. Never fall back to unchecked path resolution.
2. Verify owner and effective ACLs for the trusted roots and parents. Demonstrate denial of write access to an untrusted account. Check that job ACLs keep other accounts out and that opened inputs remain read-only.
3. Test direct symlinks, intermediate junctions, traversal and races against controlled synthetic data. Verify consistent failure codes, no unintended output publication, and preservation of unrelated files. Capture sanitized test and ACL evidence and verify a successful regular-file case.

**Dependencies and closure:** Close the Windows portion of A12 only after the adapter and real Windows evidence satisfy the above checks. A09 remains required for PE fixture acceptance. A06 remains required for final isolated runtime acceptance.


## Conditional Part 04 source prerequisites

Part 04 introduces the PE metadata adapter. After user approval of Part 03, platform-independent adapter source and synthetic contract tests can proceed from the verified snapshot and checked-reader contracts. Real PE fixture validation requires A09 evidence, use of Windows secure ingestion requires A12, and isolated analysis runtime acceptance requires A06. Close each mandatory deferred criterion with genuine evidence before final release acceptance. Part 04's source and synthetic results are recorded in the [development report](development/part-04.md).


## A16 · Real PE32+ x64 metadata extraction

**Status:** BLOCKED. Only synthetic PE structures were available for LIEF validation.

**Procedure and evidence:** Complete the A09 build and provenance gate. Transfer the approved artifact, source identity, size, compiler and flags, and measured SHA-256 to the trusted Linux fixture workspace. Verify and ingest the approved ID through Part 03, then run the locked LIEF adapter. Static PE metadata analysis can run in the Linux analysis VM using the transferred approved fixture. Windows secure-open under A12 is a separate platform requirement. Retain sanitized metadata showing AMD64, PE32+, image kind, section bounds and file identity. Reverify the snapshot after the worker.

**Closure:** Actual extraction must succeed for the approved compiler-generated fixture. Synthetic input does not satisfy A16.

## A17 · Independent PE entry and section offsets

**Status:** BLOCKED pending a real fixture and independent reference output.

**Procedure and evidence:** Use the same A16 binary ID and integrity-verified snapshot. Capture `dumpbin /headers` and `dumpbin /imports` from the verified Windows environment, including tool version and exit codes. Compare the entry RVA and raw file offset in table order for every section. An equivalent read-only tool can provide separately identified preliminary evidence. Record exact discrepancies and reconcile them before closure. [PE metadata runbook](runbooks/pe-metadata.md)

**Closure:** A reproducible, field-by-field comparison of the real approved bytes agrees with the verified independent reference. A06, A09 and Windows A12 remain separate requirements.


## Conditional Part 05 source prerequisites

After user approval of Part 04, the Part 05 source and contract tests can use the three verified ELF fixtures and the existing trusted ingestion contract. A06, A09, A12, A16 and A17 remain open for their respective runtime and final release acceptance gates. The final audit independently repeated static extraction and GNU reference comparison on all three approved ELF fixtures in the Debian workspace. The subprocess resource controls are established there. Final Ubuntu offline runtime validation remains open. [Part 05 development record](development/part-05.md)


## Conditional Part 06 source prerequisites

Part 06 source work requires user approval of Part 05. Use the locked environment, all three verified ELF fixtures, the existing PE and ELF metadata contracts, and the independently checked snapshots. Reverify the manifest and effective configuration in the working environment. Use the recorded static reference observations as a baseline. Real PE validation still requires A09, A16 and A17, and Windows secure intake requires A12. The final offline runtime requires A06. These requirements remain open during conditional source progression.


## Conditional Part 07 source prerequisites

Part 07 source work requires Part 06 review and approval. Reuse the locked environment, manifest-approved fixtures and Part 03 snapshot contract. Capstone work requires the independently verified executable file spans and the existing instruction and resource budgets. The final static-feature audit repeated the three ELF comparisons and synthetic PE checks. These observations establish a Linux ELF baseline and a synthetic PE regression baseline. Real compiler-generated PE feature validation remains deferred with A09, A16 and A17. Windows secure-open and isolated Ubuntu runtime validation remain open as A12 and A06. [Part 06 development record](development/part-06.md)


## A35 · Ghidra and Capstone comparison

**Status:** BLOCKED. The reviewed Ghidra instruction listing/export contract is unavailable in Part 07.

**Closure procedure:** After approval of the Part 08 source work, use the verified Ghidra and JDK in the approved isolated environment. Analyze the same approved fixture SHA-256 used by Capstone, with the language and image base recorded. Export Ghidra instruction addresses, mnemonics and sizes within the independently verified `classify`, `sum_small` and `main` ranges. Relate reported Ghidra program addresses to ELF link-time VAs using the recorded image base and load mapping. Compare each selected link-time address, instruction size and normalized mnemonic against the Capstone evidence. Record lowercase mnemonic conversion and the exact aliases permitted in the comparison. Investigate missing, extra or divergent observations and document their resolution before closing A35. Retain both tool versions, input identity, selected ranges, address conversion and comparison results. Recheck the pinned snapshot digest and identity after both tool runs. Use the verified O0 and O2 ranges separately. Leave stripped ranges unavailable until independently established. GNU objdump results are supplementary evidence.

## Conditional Part 08 source prerequisites

Obtain Part 07 review and approval. Reuse the locked toolchain, manifest-approved read-only snapshots and verified file-backed ranges. Establish a bounded, versioned Ghidra instruction export before closing A35. Compiler-generated PE validation remains dependent on A09, A16 and A17. Windows secure-open and isolated runtime verification remain open as A12 and A06.


## Part 08 local observations and Part 09 prerequisites

The Debian workspace repeated genuine Ghidra headless runs on the three approved ELF fixtures in the final audit. The two unstripped fixtures matched Capstone on 50 selected instructions after documented mnemonic normalization. A35 remains blocked until the same fixture digests and ranges are compared in the approved isolated Ubuntu VM. The O0 GUI inspection in that VM remains a manual step. A06 tracks the VM isolation checks and A09, A12, A16 and A17 track the outstanding Windows and real PE checks. [Measured Part 08 evidence](development/part-08.md)

Part 09 source work requires Part 08 review and approval. Reuse the locked toolchain, reviewed versioned headless export, verified executable ranges and unchanged snapshot contract. Preserve function-candidate uncertainty, discontiguous bodies, normalized addresses, and all deferred criteria.

## Part 09 local observations and Part 10 prerequisites

Ghidra exported CFG observations on the three approved ELF snapshots in Debian. GNU references independently confirmed the O0 `classify` branches and the `sum_small` loop. The final audit repeated all three ELF runs with both exporter versions. Self-loops, missing destinations and exceptional or external flows were verified with synthetic graph and export cases. Real PE CFG validation requires the approved compiler-generated fixture and the previous A09, A16 and A17 evidence. A06, A12 and the offline Ubuntu comparison for A35 remain open. [Part 09 development record](development/part-09.md)

Part 10 source work requires user review and approval of Part 09. Reuse the locked toolchain, verified snapshots, stable function and block identities, validated executable mappings and bounded headless protocol. Establish independently verified direct call and reference sites on the approved fixtures. Preserve unresolved and external observations and keep the open runtime criteria in the deferred register.

## Part 10 local observations and Part 11 prerequisites

The locked Ghidra exporter verified direct calls on three approved ELF artifacts and a privately compiled educational recursion control in Debian. The control established a real self-edge, repeated sites for one pair and an unresolved callback. Actual PE call and reference validation still depends on the approved compiler-generated fixture and A09, A16 and A17. A06, A12 and isolated Ubuntu Ghidra–Capstone comparison A35 remain open. [Part 10 development record](development/part-10.md)

Part 11 source work requires Part 10 review and approval. Reuse the locked toolchain, verified manifests and snapshots, unchanged analysis schema, stable function and site identities, and explicit known, partial and unresolved evidence. Establish reproducible feature-export inputs and preserve the fixture and engine provenance. Carry forward the deferred runtime criteria.


## Part 14 CI follow-up for inherited ELF deadlines

Repeat the Part 10 controlled scheduling experiment on the supported CI runners. Record CPU quota, memory ceilings, throttling and bounded timing observations separately for isolated tests and concurrent headless jobs. Keep the production single-worker configuration distinct from test scheduling and preserve the current deadline and assertions. Check scheduler and worker startup behavior before increasing CI job concurrency. [Part 10 timeout investigation](development/part-10.md#parallel-timeout-investigation)


## Part 11 local observations and Part 12 prerequisites

The versioned feature exporter was verified against the GNU references, checked snapshots and prior analysis evidence of four approved ELF artifacts in Debian. The stripped build retains unknown instruction observations. Its independently observed GNU build ID matches O0, while the approved SHA-256 values differ. Runtime module mapping remains unavailable pending separate mapping evidence. Real compiler-generated PE feature validation still depends on A09, A16 and A17. A06, A12 and the isolated Ubuntu comparison A35 remain open. The Part 14 worker scheduling follow-up continues. [Part 11 development record](development/part-11.md)

Part 12 source work requires Part 11 review and approval. Preserve the accepted job and snapshot identity, the immutable analysis and feature contracts, the reproducible feature payload digest, and distinct complete, partial and unknown evidence. Use approved fixture inputs and the locked runtime environment for job lifecycle verification. Carry forward the deferred runtime criteria.

## Part 12 local observations and Part 13 prerequisites

Part 12 verified SQLite lifecycle, Linux process supervision, and committed evidence retrieval on approved ELF inputs in the development environment. A06, A09, A12, A16, A17 and A35 remain blocked. Real PE jobs require approved compiler-generated fixtures and their independent comparisons. The final Linux supervision probes cover supported descendants in separate sessions, including descendants retaining output descriptors. Unconfirmed cleanup reserves the worker slot pending exclusive reconciliation and independent confirmation. Disk and aggregate RSS observations are sampled. Provisioned VM isolation and any stricter whole-job resource controls remain subject to separate validation. The Part 10 CPU contention finding and Part 14 CI follow-up still apply.

Part 13 source work requires Part 12 review and approval. Its consumers must use the committed index and the bounded result reader, preserve the distinction between complete, partial, failed, timed-out, unavailable and corrupt results, and expose only validated identities and sanitized reason codes. Carry forward the existing deferred runtime criteria.

## Part 13 local observations and Part 14 prerequisites

The local reporting surface was verified with approved ELF evidence and the locked development environment. Real compiler-generated PE, Windows filesystem and isolated Ubuntu closure requirements carry forward. Loopback HTTP verification does not establish a multi-user or remote deployment boundary.

Part 14 requires Part 13 review and approval. Reuse the accepted report schemas, exit codes, verified reader, offline CSP and single-worker defaults. Preserve the Part 10 CPU contention observation and existing Part 14 scheduling follow-up when adding quality checks or measuring performance.

## Part 14 local observations and Part 15 prerequisites

The five-family matrix records ten MSVC targets as blocked pending the approved Windows compiler, linker and independent PE evidence. Existing A06, A09, A12, A16, A17 and A35 closure requirements carry forward. Full isolated Ubuntu Ghidra acceptance remains independent of hosted CI. The inherited HTTPX TestClient deprecation remains a test-only compatibility follow-up while the locked transport continues to pass.

Part 15 requires review and approval of the benchmark and quality evidence, resolution or explicit disposition of open checks, and the existing controlled release prerequisites. Preserve the single-worker limits and the Part 10 scheduling record.

## Part 15 priority checklist

1. **Ubuntu boundary evidence (A06, A72).** On the approved Ubuntu x86-64 VM, record the CPU, memory and disk allocations and the guest account and privileges. Inspect the hypervisor configuration for absent host shares and disabled shared clipboard and drag-and-drop. Confirm the guest mount list and record that DNS and outbound connections fail in the approved offline execution state. Keep sanitized observations of each check.
2. **Approved real PE artifacts (A09).** In the approved Visual Studio x64 developer environment, build the original educational PE fixtures and the ten pending MSVC benchmark variants. Record MSVC and linker versions, exact flags, source and artifact SHA-256, sizes and independent reference observations. Transfer only authorized artifacts and provenance to the trusted analysis VM.
3. **Windows source gate and later runtime verification (A12).** Implement and review the handle-relative NTFS adapter with reparse-tag, object type, stable file identity and ACL checks. Then exercise junctions, symlinks, drive-relative and UNC inputs, alternate data streams, path substitution and denied ACLs on real NTFS. Keep Windows fail-closed while this source and runtime work remains open.
4. **Real metadata, mapping and reports (A16, A17, A73).** Analyze the same approved PE bytes in the isolated Linux analysis VM. Compare against recorded `dumpbin` headers and imports, entry RVA and raw section file offsets. Verify both PE and ELF through stable snapshot provenance, Ghidra/Capstone, graphs, SQLite publication, JSON, HTML and loopback API. Preserve observed limitations and hashes.
5. **Engine and GUI evidence (A35).** Repeat the documented Ghidra–Capstone comparison in the approved isolated Ubuntu VM and complete the manual O0 Ghidra GUI inspection. Preserve independent selected-range and address-space evidence.
6. **Source candidate closeout (A75).** The owner approved the private source handover and selected MIT. Active development concluded at v1.0.0-rc.1. Future maintainers or users may resume the outstanding work above. Stable release and changes to repository visibility require separate authorization.
