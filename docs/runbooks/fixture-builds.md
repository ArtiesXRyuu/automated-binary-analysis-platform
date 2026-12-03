# Educational fixture builds and evidence

The only approved source for this driver is [score.c](../../fixtures/src/score.c). The driver checks the exact SHA-256 and compiles a private copy of the verified bytes. It fixes output names and compiler arguments, and has no command that accepts an external artifact or approves a path supplied by the operator. Git preserves the source's LF bytes on Windows. Build in a trusted checkout under the operator's control. Keep the managed output directory private from concurrent writers. Generated binaries, debug files, logs, and manifests belong beneath ignored `workspace/fixtures/`.

## Linux ELF64 x86-64

With a native GCC-compatible driver, GNU binutils, and `file` available, run:

```sh
python3 scripts/fixture.py build-elf
python3 scripts/fixture.py manifest
python3 scripts/fixture.py verify
```

The driver uses `-O0 -g` and `-O2 -g` and captures compiler and linker arguments with the driver's `-v` trace. The stripped variant is made from a separate O0 copy with `strip --strip-debug --strip-unneeded`. It validates the ELF class, byte order, and machine and records `readelf -h -l -S -W`, `nm -n`, and `file -b` output. The record includes the actual argument array, working directory, exit status, compiler and linker versions, environment, and measured hash and size. A deterministic manifest order does not imply cross-environment byte-for-byte reproducibility.

## Windows PE32+ x64

Use an x64 Visual Studio Developer Command Prompt or Developer PowerShell with `cl` and `dumpbin` on PATH. Use Python 3.12. From PowerShell run:

```powershell
.\scripts\build-pe.ps1
```

From the Developer Command Prompt run `python scripts\fixture.py build-pe`. The driver checks the x64 Visual Studio environment and compiler banner, builds `/Od /Zi` and `/O2` with `/MACHINE:X64`, and validates AMD64 and PE32+ through dumpbin. Object and PDB files stay in `workspace/fixtures/pe/debug/`, outside the analysis input set. After provisioning verified Windows `jsonschema` dependencies, run `python scripts\fixture.py manifest` and `python scripts\fixture.py verify`. Manifest and verification use the host's format reference tool. Keep generated PE evidence in the Windows build checkout unless the destination has the required verified tools. The MSVC build is pending an actual Windows run. The source and script are available for that validation.

## Records and cleanup

- `build-elf` and `build-pe` publish a platform directory only after every build, hash, and format check succeeds. The `part02-build.json` log retains local paths and stays outside Git. The driver reports an error and exits 2 on unavailable tools, invalid input, or command failure. Successful operations exit 0. A build refuses to reuse an existing platform output directory. Preserve earlier record versions in a separate ignored local directory before rebuilding.
- `manifest` accepts only the fixed output families, approved source digest, and recorded compiler/target metadata. It checks the actual artifact hashes, sizes, and format with the reference tool before writing `manifest-part02.json` atomically. `verify` repeats these checks and compares all manifest fields to the current records. Local evidence assumes a trusted checkout and build record. The manifest is a measurement and approval record for this controlled workflow.
- `python3 scripts/fixture.py clean` checks the managed paths and build records. It removes only named files whose hashes match, the matching generated manifest, and empty managed output directories. It rejects symlinks, reparse points, unexpected entries, and modified outputs. It leaves other workspace content intact. If it refuses cleanup, inspect the affected directory locally and recover the evidence before rebuilding.

Never execute the generated binaries. See [ground truth](../../fixtures/expected/README.md) for the boundary between source expectations and binary evidence.
