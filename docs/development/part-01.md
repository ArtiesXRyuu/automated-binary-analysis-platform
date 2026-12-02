# Part 01 · Foundation and architecture

Technical reference: *Automated Binary Analysis & Reverse Engineering Platform Technical Booklet*, design v0.1, December 2, 2026, pages 4–9 and Appendices A and B.

## Repository and visibility history

- The initial `work` branch was clean. It tracked only `README.md`. `HEAD` and `origin/main` pointed to `8d4e135f09f6e1b9876823fc0c4fc8342e5cd438` (`Initial commit`).
- Created `design/foundation` from `origin/main` with `git switch --no-track -c design/foundation origin/main`.
- The first verification returned `visibility: public` and `private: false` from GitHub, so A05 was recorded as `FAIL`. After the user changed the repository visibility, GitHub reported `visibility: private` and `default_branch: main`, and A05 passed.
- Final verification confirmed that `origin` points to `https://github.com/ArtiesXRyuu/automated-binary-analysis-platform.git`. Ran `git fetch origin` to refresh references and `git ls-remote --symref origin HEAD refs/heads/main refs/heads/design/foundation` to check remote branch state. The base was current at the initial commit, and GitHub still reported a private repository with default branch `main`.

## Scope and final review

Part 01 delivers the README, roadmap, repository rules and ignore policy, architecture and threat model, eight ADRs, scope and acceptance records, configuration defaults and validation, evidence and fixture manifest schema drafts, and contract tests. The tool lock contains candidate records only. All 18 entries remain `NOT VERIFIED`. Finalization translated repository documentation into English and retained the visibility history above.

The analysis evidence schema retains the Appendix A core. It uses a closed object model, lowercase UUIDv4 and tagged address values, and explicit unknown and partial semantics. Cross-field checks for references, authorization, mappings, limits, and result state remain future implementation. The configuration validator is the only product code in this part.

## Observed results

| Check | Result |
| --- | --- |
| `python3 -m unittest discover -s tests/contracts -v` | 18 passed with Python 3.12.14, including seven schema tests using the environment's existing `jsonschema`. |
| `python3 -S -m unittest discover -s tests/contracts -p test_config.py` | 11 passed with site packages disabled. |
| Both schemas checked with `Draft202012Validator.check_schema` | Both passed the Draft 2020-12 metaschema. The test inputs are in-memory document shapes with no actual fixture or run data. |
| Booklet reconciliation and ignore checks | 15 branch mappings and 75 criteria reconciled. All specified TOML defaults matched. `git check-ignore --stdin` matched 19 excluded and six visible paths. |
| `git diff --check` and `git diff --cached --check` | Passed. |

The effective configuration SHA-256 is `eb260269811ede708d3b56eb941e5f16604c828e0f6c37c5b2d39bf51709989a`. The reviewed change contains no credentials, personal information, generated binaries, or analysis output. The Part 01 work did not execute targets, install analysis engines, change VM settings, or build fixtures.

## Acceptance

**Recommendation: READY for independent review.** A01–A05 passed. A06–A75 remain `NOT RUN`. Toolchain compatibility, VM isolation, runtime resource enforcement, and end-to-end analysis remain pending. [Acceptance matrix](../acceptance.md)

Part 02 has not started. It requires approval of Part 01. Its planned inputs include the VM profile, official tool releases and checksums, and authorized educational fixture sources with build provenance.
