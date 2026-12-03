# Deferred runtime validation

Part 02 source delivery is conditional. The runtime checks in this register remain open until evidence is collected in the specified environments.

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

After user approval, Part 03 source development can use the approved ELF fixtures from the Part 02 driver and synthetic contract-test inputs. Platform-independent reader and fixture-integrity tests can be developed and run on Linux using the verified ELF manifest. Windows reparse-point and ACL behavior requires a Windows environment. PE-specific runtime acceptance requires A09 evidence, and actual VM isolation remains mandatory for final runtime acceptance. Conditional source progression does not waive any criterion. Part 03 has not started.
