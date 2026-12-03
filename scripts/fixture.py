#!/usr/bin/env python3
"""Build and verify only the repository's approved educational score fixture."""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("fixtures/src/score.c")
SOURCE_SHA256 = "2ba63734b670a6beacb970532c6c4e6ecd71f71fae9733360e5b69cf43b70eac"
OUTPUT = Path("workspace/fixtures")
MANIFEST = OUTPUT / "manifest-part02.json"
METADATA = "part02-build.json"
RECORD_VERSION = 2
FUNCTIONS = ["classify", "sum_small", "main"]
VARIANTS = {
    "elf": {
        "score-elf-o0": ("score-O0", ("-O0", "-g")),
        "score-elf-o2": ("score-O2", ("-O2", "-g")),
        "score-elf-stripped": (
            "score-stripped", ("-O0", "-g", "strip", "--strip-debug", "--strip-unneeded"),
        ),
    },
    "pe": {
        "score-pe-od": (
            "score-Od.exe", ("/nologo", "/Od", "/Zi", "/link", "/MACHINE:X64",
                             "/INCREMENTAL:NO", "/DEBUG:FULL"),
        ),
        "score-pe-o2": (
            "score-O2.exe", ("/nologo", "/O2", "/link", "/MACHINE:X64", "/INCREMENTAL:NO"),
        ),
    },
}
DEBUG_FILES = {"score-Od.obj", "score-Od.pdb", "score-Od-compiler.pdb", "score-O2.obj"}


class FixtureError(ValueError):
    """The fixture operation cannot be completed safely."""


def checked_path(root, relative, *, file=False, missing_ok=False):
    """Reject redirects and special files along a controlled repository-relative path."""
    if relative.anchor or not relative.parts or ".." in relative.parts:
        raise FixtureError("expected a repository-relative path")
    path = root
    for index, part in enumerate(relative.parts):
        path = path / part
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            if missing_ok:
                return root / relative
            raise FixtureError(f"missing path: {relative.as_posix()}") from None
        reparse = getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        expected = stat.S_ISREG if file and index == len(relative.parts) - 1 else stat.S_ISDIR
        if reparse or not expected(metadata.st_mode):
            raise FixtureError(f"unsafe path component: {path.relative_to(root).as_posix()}")
    return path


def digest_file(path, limit):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while data := stream.read(65536):
            size += len(data)
            if size > limit:
                raise FixtureError(f"file exceeds fixture size limit: {path.name}")
            digest.update(data)
    return digest.hexdigest(), size


def approved_source(root):
    with checked_path(root, Path("configs/default.toml"), file=True).open("rb") as config:
        limit = tomllib.load(config)["limits"]["file_bytes"]
    source = checked_path(root, SOURCE, file=True)
    with source.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit or hashlib.sha256(data).hexdigest() != SOURCE_SHA256:
        raise FixtureError("score.c does not match the approved Part 02 source")
    return data, limit


def require_tools(names):
    tools = {}
    for name in names:
        path = shutil.which(name)
        if not path:
            raise FixtureError(f"required tool is unavailable: {name}")
        tools[name] = str(Path(path).resolve())
    return tools


def run_command(args, cwd, log):
    env = {**os.environ, "LC_ALL": "C"}
    if os.name == "nt":
        env["VSLANG"] = "1033"
    for override in ("CL", "_CL_", "LINK", "_LINK_", "GCC_EXEC_PREFIX", "COMPILER_PATH"):
        env.pop(override, None)
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, errors="replace",
                            env=env, timeout=120, check=False)
    log.append({
        "argv": args, "cwd": str(cwd), "exit_status": result.returncode,
        "stdout": result.stdout, "stderr": result.stderr,
    })
    if result.returncode:
        raise FixtureError(f"{Path(args[0]).name} exited {result.returncode}: "
                           f"{(result.stderr or result.stdout).strip()[-1500:]}")
    return result.stdout + result.stderr


def build_tools(target):
    if target == "elf":
        if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
            raise FixtureError("ELF build requires a Linux x86-64 development environment")
        return require_tools(("cc", "ld", "readelf", "nm", "strip", "file"))
    if os.name != "nt" or os.environ.get("VSCMD_ARG_TGT_ARCH", "").lower() != "x64":
        raise FixtureError("PE build requires an x64 Visual Studio Developer environment")
    return require_tools(("cl", "dumpbin"))


def build_elf(root, source, stage, tools, log):
    cc = tools["cc"]
    target = run_command([cc, "-dumpmachine"], root, log).strip()
    if not re.fullmatch(r"x86_64-[\w.-]*linux[\w.-]*", target):
        raise FixtureError(f"compiler does not target Linux x86-64: {target}")
    version = run_command([cc, "--version"], root, log).splitlines()[0]
    run_command([tools["ld"], "--version"], root, log)
    for identifier in ("score-elf-o0", "score-elf-o2"):
        name, flags = VARIANTS["elf"][identifier]
        run_command([cc, "-v", *flags, str(source.relative_to(root)), "-o",
                     str((stage / name).relative_to(root))], root, log)
    stripped = stage / "score-stripped"
    shutil.copyfile(stage / "score-O0", stripped)
    run_command([tools["strip"], "--strip-debug", "--strip-unneeded", str(stripped)], root, log)
    return Path(cc).name, version, target


def build_pe(root, source, stage, tools, log):
    (stage / "debug").mkdir()
    version = None
    for name, flags in VARIANTS["pe"].values():
        stem = Path(name).stem
        link = flags.index("/link")
        args = [
            tools["cl"], *flags[:link], "/Bv", f"/Fe{name}", f"/Fodebug/{stem}.obj",
        ]
        if "/Zi" in flags:
            args.append(f"/Fddebug/{stem}-compiler.pdb")
        args.extend([str(source), *flags[link:]])
        if "/Zi" in flags:
            args.append(f"/PDB:debug/{stem}.pdb")
        output = run_command(args, stage, log)
        match = re.search(r"(?im)^.*(?:\bVersion\s+[0-9.]+|\bCompiler Version\s+[0-9.]+).*\bx64\b.*$",
                          output)
        if not match:
            raise FixtureError("MSVC did not report an x64 compiler version")
        compiler_version = match.group().strip()
        if version is not None and version != compiler_version:
            raise FixtureError("MSVC version changed between builds")
        version = compiler_version
    return "MSVC cl", version, "x86_64-pc-windows-msvc"


def check_artifact_format(target, path, tool, root, log, *, detailed=False):
    if target == "elf":
        options = ["-h", "-l", "-S", "-W"] if detailed else ["-h"]
        header = run_command([tool, *options, str(path)], root, log)
        for pattern in (r"Class:\s+ELF64", r"Data:.*little endian",
                        r"Machine:\s+Advanced Micro Devices X86-64"):
            if not re.search(pattern, header):
                raise FixtureError(f"expected a little-endian ELF64 x86-64 artifact: {path.name}")
    else:
        header = run_command([tool, "/headers", str(path)], root, log)
        if not re.search(r"(?im)^\s*8664\s+machine\b", header) or not re.search(
            r"(?im)^\s*20b\s+magic\b", header
        ):
            raise FixtureError(f"expected a PE32+ x64 artifact: {path.name}")


def inspect_artifact(target, path, tools, root, log):
    header_tool = tools["readelf" if target == "elf" else "dumpbin"]
    check_artifact_format(target, path, header_tool, root, log, detailed=True)
    if target == "elf":
        run_command([tools["nm"], "-n", str(path)], root, log)
        run_command([tools["file"], "-b", str(path)], root, log)
    else:
        run_command([tools["dumpbin"], "/symbols", str(path)], root, log)


def build(root, target):
    tools = build_tools(target)
    source_bytes, limit = approved_source(root)
    destination = checked_path(root, OUTPUT / target, missing_ok=True)
    if destination.exists():
        raise FixtureError(f"{OUTPUT / target} already exists; verify it or use clean before rebuilding")
    output = checked_path(root, OUTPUT, missing_ok=True)
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    checked_path(root, OUTPUT)
    with tempfile.TemporaryDirectory(prefix=".part02-", dir=output) as temporary:
        private = Path(temporary)
        source = private / SOURCE.name
        source.write_bytes(source_bytes)
        stage = private / target
        stage.mkdir()
        log = []
        compile_fixture = build_elf if target == "elf" else build_pe
        compiler, version, triple = compile_fixture(root, source, stage, tools, log)
        artifacts = {}
        for identifier, (name, _) in VARIANTS[target].items():
            artifact = checked_path(stage, Path(name), file=True)
            sha256, size = digest_file(artifact, limit)
            if not size:
                raise FixtureError(f"empty artifact: {name}")
            inspect_artifact(target, artifact, tools, root, log)
            artifacts[identifier] = {"sha256": sha256, "size": size}
        if digest_file(source, limit)[0] != SOURCE_SHA256:
            raise FixtureError("private source copy changed during the build")
        approved_source(root)
        debug = {}
        if target == "pe":
            for path in (stage / "debug").iterdir():
                if path.name not in DEBUG_FILES:
                    raise FixtureError(f"unrecognized compiler debug output: {path.name}")
                debug[path.name] = measured_file(stage, Path("debug") / path.name, limit)
        record = {
            "record_version": RECORD_VERSION, "profile": target, "source_sha256": SOURCE_SHA256,
            "compiler": compiler, "compiler_version": version, "target": triple,
            "environment": {"os": platform.system(), "release": platform.release(),
                            "machine": platform.machine(), "python": platform.python_version()},
            "artifacts": artifacts, "debug": debug, "commands": log,
        }
        (stage / METADATA).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        if checked_path(root, OUTPUT / target, missing_ok=True).exists():
            raise FixtureError("fixture output appeared during the build")
        stage.rename(destination)
    for identifier, observed in artifacts.items():
        print(f"{identifier}: {observed['sha256']} ({observed['size']} bytes)")


def read_record(root, target):
    record_path = checked_path(root, OUTPUT / target / METADATA, file=True)
    record = json.loads(record_path.read_text(encoding="utf-8"))
    if not isinstance(record, dict) or (
        type(record.get("record_version")) is not int or record["record_version"] != RECORD_VERSION
        or record.get("profile") != target
        or record.get("source_sha256") != SOURCE_SHA256
        or not isinstance(record.get("artifacts"), dict)
        or set(record["artifacts"]) != set(VARIANTS[target])
        or not isinstance(record.get("debug"), dict)
        or set(record["debug"]) - (DEBUG_FILES if target == "pe" else set())
        or not all(isinstance(record.get(key), str) and record[key]
                   for key in ("compiler", "compiler_version", "target"))
        or not isinstance(record.get("commands"), list) or not record["commands"]
        or any(not isinstance(item, dict) or type(item.get("exit_status")) is not int
               or item["exit_status"] != 0
               for item in record["commands"])
    ):
        raise FixtureError(f"invalid {target} build provenance")
    expected_target = r"x86_64-[\w.-]*linux[\w.-]*" if target == "elf" else "x86_64-pc-windows-msvc"
    if not re.fullmatch(expected_target, record["target"]):
        raise FixtureError(f"unsupported build target: {record['target']}")
    return record


def validate_manifest(document, root):
    from jsonschema import Draft202012Validator

    schema_path = checked_path(root, Path("fixtures/manifest.schema.json"), file=True)
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    error = next(Draft202012Validator(schema).iter_errors(document), None)
    if error:
        raise FixtureError(f"manifest schema violation at {error.json_path}: {error.message}")
    ids = [item["id"] for item in document["fixtures"]]
    if len(set(ids)) != len(ids):
        raise FixtureError("duplicate fixture ID")


def measured_file(root, relative, limit):
    sha256, size = digest_file(checked_path(root, relative, file=True), limit)
    return {"sha256": sha256, "size": size}


def make_manifest(root):
    _, limit = approved_source(root)
    entries = []
    for target, variants in VARIANTS.items():
        if not checked_path(root, OUTPUT / target, missing_ok=True).exists():
            continue
        record = read_record(root, target)
        header_tool = "readelf" if target == "elf" else "dumpbin"
        tool = require_tools((header_tool,))[header_tool]
        for identifier, (name, flags) in variants.items():
            relative = OUTPUT / target / name
            measured = measured_file(root, relative, limit)
            if measured != record["artifacts"][identifier]:
                raise FixtureError(f"artifact hash or size differs from its build record: {identifier}")
            check_artifact_format(target, checked_path(root, relative, file=True), tool, root, [])
            entries.append({
                "id": identifier, "path": relative.as_posix(), "expected_sha256": measured["sha256"],
                "expected_size": measured["size"], "format": "ELF64" if target == "elf" else "PE64",
                "architecture": "x86_64", "platform": "linux" if target == "elf" else "windows",
                "authorization": {"kind": "self_authored", "reference": "part-02-score"},
                "source": {"path": SOURCE.as_posix(), "sha256": SOURCE_SHA256},
                "build": {"compiler": record["compiler"],
                          "compiler_version": record["compiler_version"],
                          "flags": list(flags), "expected_source_functions": FUNCTIONS},
            })
    if not entries:
        raise FixtureError("no approved Part 02 build records found")
    document = {"schema_version": "1.0.0", "fixtures": sorted(entries, key=lambda entry: entry["id"])}
    validate_manifest(document, root)
    return document


def write_manifest(root):
    document = make_manifest(root)
    output = checked_path(root, MANIFEST, file=True, missing_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=output.parent,
                                     prefix=".manifest-", delete=False) as temporary:
        temporary_path = Path(temporary.name)
        try:
            temporary.write(json.dumps(document, indent=2) + "\n")
            temporary.close()
            temporary_path.replace(output)
        finally:
            temporary_path.unlink(missing_ok=True)
    print(f"{len(document['fixtures'])} approved entries written to {MANIFEST}")


def verify_manifest(root):
    path = checked_path(root, MANIFEST, file=True)
    document = json.loads(path.read_text(encoding="utf-8"))
    validate_manifest(document, root)
    if document != make_manifest(root):
        raise FixtureError("manifest differs from approved build provenance or artifact measurements")
    print(f"{len(document['fixtures'])} manifest entries verified")


def clean(root):
    _, limit = approved_source(root)
    managed = []
    for target, variants in VARIANTS.items():
        path = checked_path(root, OUTPUT / target, missing_ok=True)
        if not path.exists():
            continue
        record = read_record(root, target)
        artifacts = {name: record["artifacts"][identifier]
                     for identifier, (name, _) in variants.items()}
        allowed = set(artifacts) | {METADATA}
        if target == "pe":
            allowed.add("debug")
        for entry in path.iterdir():
            if entry.name not in allowed:
                raise FixtureError(f"refusing cleanup with unrecognized file: {entry.name}")
            relative = entry.relative_to(root)
            if entry.name == "debug":
                checked_path(root, relative)
                for item in entry.iterdir():
                    if item.name not in record["debug"]:
                        raise FixtureError(f"refusing cleanup with unrecognized debug file: {item.name}")
                    item_relative = item.relative_to(root)
                    if measured_file(root, item_relative, limit) != record["debug"][item.name]:
                        raise FixtureError(f"refusing cleanup of modified debug file: {item.name}")
                    managed.append((item, False))
                managed.append((entry, True))
            else:
                if entry.name in artifacts and measured_file(root, relative, limit) != artifacts[entry.name]:
                    raise FixtureError(f"refusing cleanup of modified fixture: {entry.name}")
                managed.append((checked_path(root, relative, file=True), False))
        managed.append((path, True))
    manifest = checked_path(root, MANIFEST, file=True, missing_ok=True)
    if manifest.exists():
        document = json.loads(manifest.read_text(encoding="utf-8"))
        if document != make_manifest(root):
            raise FixtureError("refusing cleanup of a manifest that differs from the build records")
        managed.append((manifest, False))
    for path, directory in managed:
        checked_path(root, path.relative_to(root), file=not directory)
        if directory:
            path.rmdir()
        else:
            path.unlink()
    print(f"Removed {len(managed)} managed fixture files or directories")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build-elf", "build-pe", "manifest", "verify", "clean"))
    args = parser.parse_args(argv)
    try:
        if args.action.startswith("build-"):
            build(ROOT, args.action.removeprefix("build-"))
        else:
            {"manifest": write_manifest, "verify": verify_manifest, "clean": clean}[args.action](ROOT)
    except (ValueError, OSError, ImportError, subprocess.TimeoutExpired) as error:
        print(f"fixture: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
