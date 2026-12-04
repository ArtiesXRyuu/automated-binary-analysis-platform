# Quality gates and CI

Provision the locked analysis, reporting, development, build and quality wheels with SHA-256 checking before running the gates. Follow [toolchain setup](toolchain-setup.md). The hosted workflow checks the uv bootstrap wheel against the recorded publisher digest, exports the resolved lock and installs wheel artifacts only with required hashes. The project is built with the separately locked backend. Coverage, pip-audit and detect-secrets publisher hashes and licenses are recorded in `tools.lock.json`.

```sh
ruff check .
python -m scripts.quality --output workspace/quality
python -m scripts.quality_security > workspace/quality/security.json
uv export --locked --all-extras --all-groups --no-emit-project --output-file workspace/quality/requirements.txt
pip-audit --disable-pip --no-deps --require-hashes --cache-dir workspace/quality/audit-cache \
  -r workspace/quality/requirements.txt
git diff --check
```

The serial suite exercises overlapping layers. Unit cases cover checked spans, entropy, configuration and address mapping. Adapter cases run LIEF and Capstone on approved build artifacts or controlled synthetic bytes. Contract cases validate schemas, graph references, feature consumers and response models. Integration probes cover ingestion, worker, store, CLI and HTML. Security cases cover path and link handling, budgets, timeout cleanup and escaping. Regression cases preserve O0, O2 and stripped behavior and reported defects. The separately executed local campaign provides genuine Ghidra evidence. Mocked failure injection and synthetic evidence branches do not count as real engine observations.

Coverage counts all production Python under `src/binarylab`, including package entry points, Linux process supervision, adapters and workers. The summary reports lines and branches independently, per module, with missing branch arcs. Native C++ and Ghidra's Java code are separate. Tests, measurement harnesses, dependencies and the tool executables are outside the Python production denominator. The threshold is 75% branch coverage, calculated from the raw branch counts.

The Ubuntu 24.04 workflow runs serial Python checks and the fixed GNU fixture comparisons. Independent hosted native jobs use a maximum parallelism of one for the Debug, Release and ASan/UBSan matrix. Workflows on the same PR cancel superseded runs. Main pushes and PRs use read-only repository permissions. Checkout omits persisted credentials. CI uses public dependencies and repository-authored fixtures. It neither provisions full Ghidra nor uses private samples or privileged runners.

The Part 10 runner allowed two CPUs and showed an ELF deadline failure under four concurrent headless jobs. Its isolated checks passed at the same deadline. Keep the full regression runner serial, keep heavy Ghidra campaigns separate and retain one production worker. Do not infer isolated Ubuntu runtime acceptance from a hosted run. Record CPU quota, throttling and memory when comparing runner behavior.

| Action | Verified official tag | Full commit |
| --- | --- | --- |
| actions/checkout | v4.3.0 | `08eba0b27e820071cde6df949e0beb9ba4906955` |
| actions/setup-python | v5.6.0 | `a26af69be951a213d495a4c3e4e4022e16d87065` |
| actions/upload-artifact | v4.6.2 | `ea165f8d65b6e75b540449e92b4886f43607fa02` |

The pins were checked against the official upstream Git tag refs. Advisory scanning queries PyPI for the locked exact versions. A failed retrieval is an unavailable scan and fails the CI step. Found advisories fail the gate. License inventory checks known installed identifiers and fails on unresolved metadata or policy exceptions. The policy recognizes MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, PSF-2.0 and MPL-2.0. Resolve distribution obligations separately if packaging later. Secret scanning examines the checkout's tracked and eligible untracked files. Exemptions match reviewed public digest detections from the pinned prior tree or the selected wheel metadata, and preserve the other detectors. Generated outputs and raw logs stay in the ignored workspace.
