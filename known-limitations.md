# Known limitations for v1.0.0-rc.1

This private candidate is available for source review and Linux development verification. Stable release acceptance is blocked by the runtime gates, explicit user approval and the outstanding project license decision.

| Area | Current boundary |
| --- | --- |
| Runtime | Debian x86-64 development and hosted Ubuntu CI evidence. The approved isolated Ubuntu VM requires separate verification of resources, privileges, host integration and network egress. |
| ELF | Approved educational ELF64 x86-64 files. Optimized or stripped inputs, indirect transfers and uncertain discovery can produce PARTIAL or UNKNOWN observations. |
| PE | PE32+ x86-64 adapter contracts have controlled synthetic evidence on Linux. Approved real MSVC PE64 metadata, mapping and end-to-end reports remain blocked. |
| Native Windows secure access | A handle-based secure-open implementation, reparse-tag and identity checks, and ACL enforcement remain source-development work. NTFS and hostile-path regression verification must follow that implementation. Windows remains fail-closed. |
| Graphs and features | This is static evidence. Function identities are build-specific, and no cross-binary matching, semantic equivalence or runtime memory acquisition is provided. |
| Resource controls | Application read and output budgets, process rlimits and deadlines, and sampled process-tree RSS and workspace observations. Child cleanup and resource controls do not establish VM isolation. |
| Service | Read-only IPv4 loopback deployment without application authentication. Multi-user, proxy and remote deployment remain outside v1 scope. |
| License and distribution | No project license has been approved. Keep source and candidate artifacts private until the owner reviews project licensing, third-party notice requirements and distribution rights. |

The six inherited blocked criteria, ten PE benchmark slots and manual Ghidra GUI observation remain open. [Runtime validation register](docs/deferred-runtime-validation.md)
