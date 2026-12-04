# Assemble the private source candidate

Complete [clean installation](clean-installation.md), the native profiles, supported GNU references, advisory, license and secret scans, and the four-fixture demo before packaging. Work inside the clean checkout at the tested commit. Use the same locked environment for collection and verification.

```sh
candidate=$(python -m scripts.release_candidate build --source-commit "$(git rev-parse HEAD)" \
  --quality workspace/part15/quality/quality.json \
  --campaign workspace/part15/campaign.json --rejection workspace/part15/rejection.json)
python -m scripts.release_candidate verify "$candidate"
(cd "$candidate" && sha256sum -c SHA256SUMS)
```

The source archive contains only reviewed tracked files from the exact commit, including documentation, schemas, example configuration, changelog, fixture sources, the root MIT license and third-party notices. The two score reports come from verified SQLite results. The CycloneDX 1.6 SBOM includes locked application, build and development Python components, native project components, and externally provisioned tools. The application and project-owned native components declare SPDX `MIT` when the packaged Git snapshot declares MIT. Installed dependency versions and recognized license identifiers are compared with the lock. The source archive, sample reports, SBOM and verification summary have manifest digests. SHA256SUMS also covers the manifest and leaves its own checksum out. Recreate an archive from the same commit to compare source bytes. Fresh demo runs necessarily produce new run UUIDs.

The verification command checks the complete inventory, exact source members and bytes, each checksum and the SBOM without extracting the archive. SHA-256 checks integrity against the recorded digests. Publisher identity requires a separate signing and verification procedure.

Keep the candidate in the ignored private workspace. PR review is separate from merging, tagging, publishing a release or changing repository visibility. Each of those actions requires separate user authorization. Stable release requires the original runtime gates and separate owner authorization. Preserve existing manifests and checksums under their original commits. If assembling a licensed candidate, use the exact new commit and compute a fresh manifest, SBOM and checksums. [Known limitations](../../known-limitations.md)
