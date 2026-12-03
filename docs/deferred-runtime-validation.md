# Deferred runtime validation

Part 02 and Part 03 source delivery have deferred runtime checks. The runtime checks in this register remain open until evidence is collected in the specified environments.

## A06 · Ubuntu VM isolation and resource allocation

**Status:** BLOCKED. The user's Ubuntu guest is unavailable to Codex. The Debian development and build evidence does not establish guest isolation.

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

**Status:** BLOCKED for Windows. Linux traversal, direct and intermediate symlink rejection, and non-regular input handling passed in Codex. The Windows branch currently fails closed before filesystem access. A mocked platform guard does not validate Windows filesystem behavior.

**Required environment:** Windows x64 with an operator-controlled NTFS fixture and job root. Use project-authored synthetic or approved fixture data. Exercise the UNC, drive-relative, device-name, alternate-stream and reparse-path policy against that environment.

**Procedure and evidence**

1. Add and independently review a Windows handle-based adapter. Validate each directory and file component without following reparse points. Inspect opened handles, type, file identity, and reparse tags. Never fall back to unchecked path resolution.
2. Verify owner and effective ACLs for the trusted roots and parents. Demonstrate denial of write access to an untrusted account. Check that job ACLs keep other accounts out and that opened inputs remain read-only.
3. Test direct symlinks, intermediate junctions, traversal and races against controlled synthetic data. Verify consistent failure codes, no unintended output publication, and preservation of unrelated files. Capture sanitized test and ACL evidence and verify a successful regular-file case.

**Dependencies and closure:** Close the Windows portion of A12 only after the adapter and real Windows evidence satisfy the above checks. A09 remains required for PE fixture acceptance. A06 remains required for final isolated runtime acceptance.


## Conditional Part 04 source prerequisites

Part 04 introduces the PE metadata adapter. After user approval of Part 03, platform-independent adapter source and synthetic contract tests can proceed from the verified snapshot and checked-reader contracts. Real PE fixture validation requires A09 evidence, use of Windows secure ingestion requires A12, and isolated analysis runtime acceptance requires A06. Close each mandatory deferred criterion with genuine evidence before final release acceptance. Part 04 has not started.
