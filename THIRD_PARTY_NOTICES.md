# Third-party notices

The development foundation uses separately provisioned software. This repository keeps package and release metadata in [tools.lock.json](tools.lock.json) and transitive Python artifact hashes in [uv.lock](uv.lock). Tool distributions, wheels, runtime libraries, and fixture binaries are kept outside Git. Consult the published package or tool distribution for its complete license and bundled notices.

| Component | License or notice scope |
| --- | --- |
| CPython | PSF-2.0 and bundled component notices |
| GCC and GNU Binutils | GPL-3.0-or-later, with applicable runtime or component exceptions documented by the upstream distribution |
| LLVM/Clang | Apache-2.0 WITH LLVM-exception |
| CMake and CTest | BSD-3-Clause upstream. The tested PyPI package also includes Apache-2.0 wheel packaging. |
| Ninja | Apache-2.0. See the wheel's bundled notices. |
| Git, file, SQLite | GPL-2.0-only, BSD-2-Clause, and public domain, respectively |
| Ghidra | Apache-2.0, with separate notices for bundled components |
| Eclipse Temurin OpenJDK | GPL-2.0-only WITH Classpath-exception-2.0, with bundled notices |
| MSVC, MinGW-w64 | Microsoft Visual Studio license terms and the applicable MinGW-w64 compiler/runtime distribution notices |
| uv | MIT OR Apache-2.0 |
| LIEF | Apache-2.0 |
| Capstone, NetworkX, Jinja2, Uvicorn | BSD-3-Clause |
| Pydantic, FastAPI, pytest, Ruff, mypy, jsonschema, setuptools | MIT |

Review the selected distribution's own notices when transferring or redistributing it. Repository fixtures are separately identified by their self-authored provenance.

## Resolved transitive Python distributions

The following inventory is for the 36-wheel Linux x86-64 CPython 3.12 environment. The versions and artifact digests are in `uv.lock`. Licenses below reflect the selected wheel metadata or included notices.

| License | Transitive distributions |
| --- | --- |
| MIT | annotated-doc, annotated-types, anyio, ast-serialize, attrs, h11, iniconfig, jsonschema-specifications, librt, mypy-extensions, pluggy, pydantic-core, referencing, rpds-py, typing-inspection |
| BSD-3-Clause | click, idna, MarkupSafe, Starlette |
| BSD-2-Clause | Pygments |
| Apache-2.0 | opentelemetry-api |
| Apache-2.0 OR BSD-2-Clause | packaging |
| MPL-2.0 | pathspec |
| PSF-2.0 | typing-extensions |
