# Part 13 · CLI, offline reports and local read-only API

## Scope and environment

The private repository's `feature/reporting` branch starts at `main` commit `2698073544d4fec9a9c0ce2d4071cd72f2008cf6`, the merge of PR #12. The implementation follows the technical booklet v0.1, pages 32–33 and Appendix B. The locked development run used CPython 3.12.14, SQLite 3.53.1, FastAPI 0.165.0, Jinja2 3.1.6, Uvicorn 0.55.0, Ghidra 12.2, Temurin 25.0.5.1+2, LIEF 0.17.6, Capstone 5.0.9 and NetworkX 3.7.

HTTPX 0.28.1 and its locked transitives are test dependencies used by FastAPI TestClient. The test transport runs successfully and emits Starlette's upstream HTTPX deprecation notice. The reporting runtime groups retain their previous versions. The dependency export was installed with required hashes and wheels only, before building the project with the locked local build tooling.

## Audit changes

The installable entry point supplies a stable diagnostic if a runtime import is unavailable. The wheel carries the repository-owned template, schemas, default configuration and fixed Ghidra exporter. An early package smoke test found the HTML loader was looking under the default Jinja template directory. The loader now resolves the packaged template explicitly. The installed launcher runs the same guarded worker imports as the repository entry point.

The read-only service opens SQLite using `mode=ro` and never starts a job. Public listing uses parameter-bound limits and offsets. The CLI checks the authorized fixture manifest, uses the single-worker claim path for its own submitted UUID and leaves an unrelated queue entry unchanged. The audit added a regression for the reporting snapshot of run state. Once a lookup observes a pending status, it cannot return artifacts that commit during that request. Corrupt or orphaned evidence remains unavailable through the reporting layer.

HTML uses autoescaped fixed templates, visible control-character escapes, a combined 200-node graph cap, bounded tables and a stylesheet covered by a CSP hash. The standalone and served policies are verified independently. The JSON exporter leaves the committed artifact documents unchanged and validates the wrapper against Draft 2020-12 with offline references. The API rejects noncanonical identities and unexpected Host headers, exposes no mutation or arbitrary-path operations, and serves with reload and proxy-header trust disabled.

## CLI and regression evidence

The installed CLI returned 0 for fixture listing, 2 for a forbidden bind address, 3 for a rejected fixture, 4 for doctor with missing toolchain configuration, 5 on each actual PARTIAL run, and 6 for a known TIMEOUT. Tests also distinguish pending, failed, corrupt and orphaned evidence, cover successful retrieval of a PARTIAL result with exit 0, and verify that doctor never starts an analysis.

The final Python campaign ran all 295 unique tests serially, including the 283 inherited tests and 12 focused reporting tests. Focused development executions are repeated coverage. Ruff, dependency lock and installed dependency checks, offline schema validation, Git whitespace checks and both native CTests in Debug, Release and ASan/UBSan passed. Sanitizer coverage applies to C++ only. The GNU reference scripts independently rechecked the three approved score ELF inputs for metadata, static features and Capstone disassembly. The actual CLI campaign exercised the Ghidra, CFG, call-graph and function-feature stages under supervision and compared the feature payloads to the accepted Part 11 and Part 12 values.

## Installed CLI and final fixture verification

All four actual jobs exited 5 and returned PARTIAL under their own UUID. TestClient and both real server sessions returned HTTP 200 for verified results. The kernel socket records showed `127.0.0.1:8765` for both sessions and the port closed after shutdown. The two sessions served the score workspace and the separately approved control workspace.

| Fixture | Run UUID | JSON bytes | HTML bytes |
| --- | --- | ---: | ---: |
| score-elf-o0 | `e6e0bff4-4343-4ef8-9ebc-29f4b4f0feaa` | 251,833 | 36,766 |
| score-elf-o2 | `4753b086-f364-47ab-b3eb-63b68cf1e07d` | 212,746 | 33,943 |
| score-elf-stripped | `1100b3a7-facb-4d15-a963-06f260221cd9` | 226,196 | 34,943 |
| call-graph-elf-control | `f6c3ffa9-b641-4cb5-ae11-2b4574bd3811` | 258,961 | 35,830 |

### score-elf-o0

- JSON SHA-256 `489f4e55f2d326b0c1154bc128086d6e76dcf1d39605ec5e05594e1aa91dde33`.
- HTML SHA-256 `d7d38ae2b760e4ee1451492d651464b550f21b134ce25c39a71c9b725565ec1e`.
- Manifest SHA-256 `ac49d56ba551bb7fe9d658eea6a29e53c51800f4c4e496067959d5e95ce0ef89`.
- Feature payload SHA-256 `38acf1b2bd2635d538c9e6ded5123519e8a8f1abe20504897bfeeb382020058d`.

### score-elf-o2

- JSON SHA-256 `2813cd84453140e69609d50249dfab063488e8850b961bccf5eed36e20c6812d`.
- HTML SHA-256 `07ef6e6c739ed35291e20bf9708fdbfe9f8a3c79fa709ced3b72dd13e8e68042`.
- Manifest SHA-256 `e1787b9b79410cc69395a8b4cb3ee5e0382d762284b1c30bf69f903b1ae70d39`.
- Feature payload SHA-256 `2515381ad56c4c0afcf9e129605805829023481fa11f4320c8fc8e26a476ee8a`.

### score-elf-stripped

- JSON SHA-256 `020d3d5eba750b4fd761c034ca1bdd9298868b8a1276f116aa3e733b77e9d493`.
- HTML SHA-256 `ec2fbad5675de1ce0e165ca5b16ea252476d99d3a5e9da184a1fd37bbdea0817`.
- Manifest SHA-256 `a2aecc5f616ebcc19905f05578c8decedee1206c3fad5e42ef4c0c7429582149`.
- Feature payload SHA-256 `03d03736d6f35495eae0f7d654b72f22ed86e71bf8a59c65b763583204ee1a47`.

### call-graph-elf-control

- JSON SHA-256 `591ddfbec3efa1337137e6cb85cb8fe743116d5d7871dd3819196bc2c422eff8`.
- HTML SHA-256 `d78142c220da2d4670addbbea468172812898f26b8fa0b37b63b734edd2bef40`.
- Manifest SHA-256 `a036129744b01be2328b0b24a7fd8112079a6ead45cbc905d0f98e782556e317`.
- Feature payload SHA-256 `9c33aa6e7e99b3ff905c84d99ebbcd3a8473cd350a3f5d1303ceec3b5a2c2524`.

## Remaining validation

A06, A09, A12, A16, A17 and A35 remain BLOCKED. A66–A75 remain NOT RUN. Actual compiler-generated PE, Windows filesystem validation and the isolated Ubuntu closure procedure remain deferred. Part 14 requires review and approval, and preserves the earlier scheduling follow-up without changing the limits.
