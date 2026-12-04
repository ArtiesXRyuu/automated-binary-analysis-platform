# Clean candidate installation

Use Linux x86-64, CPython 3.12, a verified GCC and CMake, and the archive-verified Ghidra and JDK versions from the lock. Use a new private checkout at the candidate SHA and a fresh virtual environment. Install the wheel set with exact hashes, including the build backend. An already prepared wheelhouse or uv cache can provide the hash-verified packages offline.

```sh
git clone --no-local <authorized-repository> candidate-checkout
cd candidate-checkout
git checkout --detach <candidate-sha>
git status --porcelain
mkdir -p workspace/part15
uv lock --offline --check --no-python-downloads
uv export --locked --all-extras --all-groups --no-emit-project \
  --output-file workspace/part15/requirements.txt
uv venv --python 3.12 --no-python-downloads workspace/part15/venv
. workspace/part15/venv/bin/activate
uv pip sync --offline --require-hashes --only-binary :all: workspace/part15/requirements.txt
uv pip check
uv pip install --offline --no-deps --no-build-isolation .
python -c 'import importlib.metadata as m; assert m.version("binarylab") == "1.0.0rc1"'
python scripts/fixture.py build-elf
python scripts/fixture.py manifest
python scripts/fixture.py verify
binarylab doctor
```

Set `BINARYLAB_GHIDRA_HOME` and `BINARYLAB_JAVA_HOME` to trusted, hash-verified installations before doctor. Validate the installed template, schemas, default config and Ghidra script from the wheel via the installed CLI. The clean build can generate different binary hashes due to compiler build paths or tool versions. Compare historical payloads only when both the binary and configuration identities match. Use the final demo command below to test the four approved ELF runs and verify generated reports.

```sh
python -m scripts.quality --output workspace/part15/quality
python -m scripts.verify_reporting --cli "$(command -v binarylab)" --rebuilt-fixtures > workspace/part15/campaign.json
python -m scripts.release_demo --cli "$(command -v binarylab)" > workspace/part15/rejection.json
```

Run the native CTest Debug, Release and ASan/UBSan profiles from the [CI runbook](quality-ci.md). Reserve a separate clean checkout for each source commit under verification. [Toolchain setup](toolchain-setup.md)
