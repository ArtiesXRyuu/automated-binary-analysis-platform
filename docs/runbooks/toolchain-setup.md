# Toolchain and dependency setup

Use [tools.lock.json](../../tools.lock.json) for official URLs, digest comparisons, licenses, and limitations. The selected dependency mechanism is [uv.lock](../../uv.lock). The resolved Python wheel set was exercised on Linux x86-64 with CPython 3.12. The Ubuntu 24.04 guest has its own acceptance checks. Windows PE compilation uses the Visual Studio tools and the Python standard library.

## Provision and verify Python wheels

On the connected provisioning system use CPython 3.12 and uv 0.13.9. Verify the uv distribution from its exact release and recorded digest before installation. Keep the package index at the official PyPI URL. The lock rejects prereleases. `analysis` and `reporting` are separate optional groups. Install both for the Part 13 CLI and loopback API. The base dependency `jsonschema` validates manifests. The Part 01 config module still uses only the standard library.

```sh
uv lock --check --no-python-downloads
mkdir -p workspace/wheelhouse
uv export --locked --all-extras --all-groups --no-emit-project \
  --format requirements-txt --output-file workspace/wheelhouse/requirements.txt
python3 -m pip download --require-hashes --only-binary=:all: \
  --index-url https://pypi.org/simple --dest workspace/wheelhouse \
  -r workspace/wheelhouse/requirements.txt
```

Export from the committed lock. Transfer the wheelhouse to a matching CPython 3.12 Linux x86-64 guest. Keep requirements and wheels together and retain publisher digests in the lock. Use the locked checks before and after transfer. Absence of a compatible wheel or a hash mismatch is a blocker. Never bypass hash or TLS verification.

```sh
uv venv --python python3.12 --no-python-downloads .venv
uv pip install --python .venv/bin/python --offline --no-index \
  --find-links workspace/wheelhouse --only-binary :all: --require-hashes \
  -r workspace/wheelhouse/requirements.txt
python3 scripts/check_toolchain.py --python .venv/bin/python
.venv/bin/python -m unittest discover -s tests/contracts -v
```

The offline wheel install is the tested dependency path. To exercise project packaging from that environment, use `uv pip install --offline --no-deps --no-build-isolation --python .venv/bin/python .` after the pinned build group is installed. Use a separate environment for the dependency-only synchronization check if the project is already installed. Windows manifest generation and verification need `jsonschema` from a separately verified Windows x64 wheel set. The Linux-only lock and wheelhouse are outside that Windows validation scope.

## Build the C++17 contract

Use the official Ubuntu build packages and a GCC or Clang compiler with C++17 support. Use MSVC from an x64 Visual Studio Developer environment on Windows. Capture the actual compiler, CMake, CTest, and generator versions. The recorded hosted Debian check used GCC 14.2.0, CMake/CTest 4.2.1, and the Ninja 1.13.0 wheel. The same release's Ninja executable reports a packaging suffix.

```sh
cmake -S . -B workspace/native-part02 -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build workspace/native-part02
ctest --test-dir workspace/native-part02 -C Release --output-on-failure
```

CTest builds a compile-only translation unit that checks the C++17 and exact-width integer requirements. It receives no fixture. For a Visual Studio generator choose `-A x64` and build and test with `--config Release` and `-C Release` respectively.

## Verify Ghidra and Java

The selected Ghidra 12.2 release's own GettingStarted guide and application properties require a 64-bit JDK 25. Use the selected Temurin 25.0.5.1+2 Linux x64 archive. Download the exact links in the lock, compute SHA-256 before unpacking, and compare it with the publisher's value. The recorded hosted Debian measurements matched both GitHub release asset digests. Record a missing publisher hash as unverified even if a local digest is available. Validate `java -version` and `javac -version` from the verified JDK.

For a target-free sanity check, set `JAVA_HOME` for the Ghidra invocation and start `support/analyzeHeadless` with zero arguments. The verified pair produced `Headless Analyzer Usage` and exit 1. This only exercises launch and JDK selection. Provide neither a project nor a target. Engine analysis and its runtime acceptance are later work.

For inventory, run `python3 scripts/inspect_environment.py`. It prints detected tools and installed packages without modifying OS settings. Run inventory separately inside each environment you plan to accept.
