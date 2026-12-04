"""Build and measure only the repository-authored benchmark programs."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import sqlite3
import statistics
import sys
import time
from importlib.metadata import version
from pathlib import Path
from tempfile import mkdtemp

from jsonschema import Draft202012Validator
from referencing import Registry

from scripts.benchmark_reference import evaluate, reference, tool
from src.binarylab.adapters.ghidra_process import (
    GHIDRA_VERSION,
    JAVA_RUNTIME,
    GhidraToolchain,
)
from src.binarylab.config import load_config
from src.binarylab.job_store import JobStore, verified_input
from src.binarylab.job_worker import run_next

ROOT = Path(__file__).resolve().parents[1]
FAMILIES = ("arithmetic", "branch", "loop", "direct", "recursion")
VARIANTS = ("elf-o0", "elf-o2", "elf-stripped", "pe-od", "pe-o2")
FLAGS = ("-std=c17", "-g0", "-fno-ident", "-fno-pie", "-no-pie", "-Wl,--build-id=none")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _build(work):
    manifest = {"schema_version": "1.0.0", "fixtures": []}
    matrix = []
    compiler = tool("gcc", "--version", cwd=work).splitlines()[0]
    stripper = tool("strip", "--version", cwd=work).splitlines()[0]
    target = tool("gcc", "-dumpmachine", cwd=work).strip()
    if not target.startswith("x86_64-") or "linux" not in target:
        raise ValueError("benchmark requires Linux x86-64 GCC")
    for family in FAMILIES:
        source = Path("fixtures/src") / f"{family}.c"
        original = ROOT / "fixtures/benchmark" / source.name
        shutil.copyfile(original, work / source)
        o0 = None
        for variant in VARIANTS:
            key = family + "-" + variant
            entry = {"id": key, "family": family, "variant": variant, "source_sha256": digest(original),
                     "build_status": "BLOCKED" if variant.startswith("pe-") else "NOT_RUN",
                     "provenance": {"source": "fixtures/benchmark/" + source.name,
                                    "authorization": "self_authored", "target": target},
                     "identity": None, "ground_truth": None, "runs": [], "performance": None,
                     "closure": None}
            matrix.append(entry)
            if variant.startswith("pe-"):
                entry["provenance"]["target"] = "Windows x64"
                entry["provenance"]["planned_flags"] = ["/nologo", "/TC", "/" + variant[3:].capitalize(),
                                                         "/link", "/MACHINE:X64", "/INCREMENTAL:NO"]
                entry["closure"] = "Compile with approved MSVC x64 and independently verify PE mappings and symbols."
                continue
            binary = Path("workspace/fixtures") / key
            flags = [*FLAGS, "-O2" if variant == "elf-o2" else "-O0"]
            strip = variant == "elf-stripped"
            try:
                tool("gcc", *flags, str(source), "-o", str(binary), cwd=work)
                truth = reference(str(binary), family, variant, work)
                if strip:
                    tool("strip", "--strip-all", str(binary), cwd=work)
                    stripped = reference(str(binary), family, variant, work)
                    geometry = ("text_va", "text_offset", "text_size", "text_sha256")
                    if o0 is None or any(stripped[k] != o0[k] or truth[k] != o0[k] for k in geometry):
                        raise ValueError("stripped executable mappings or bytes differ")
                    truth = o0 | {"reference_build": family + "-elf-o0"}
                elif variant == "elf-o0":
                    o0 = truth
                sha, size = digest(work / binary), (work / binary).stat().st_size
                entry["identity"] = {"sha256": sha, "size_bytes": size}
                entry["ground_truth"] = truth
                entry["provenance"].update({"compiler": compiler, "flags": flags,
                                            "build_command": ["gcc", *flags, str(source), "-o", str(binary)],
                                            "strip_command": ["strip", "--strip-all", str(binary)] if strip else None,
                                            "strip_tool": stripper if strip else None})
                entry["build_status"] = "PASS"
                manifest["fixtures"].append({"id": key, "path": str(binary), "expected_size": size,
                                             "expected_sha256": sha, "format": "ELF64", "architecture": "x86_64",
                                             "platform": "linux", "source": {"path": str(source), "sha256": digest(original)},
                                             "authorization": {"kind": "self_authored", "reference": "Part 14 benchmark"},
                                             "build": {"compiler": "gcc", "compiler_version": compiler,
                                                       "flags": flags + (["strip --strip-all"] if strip else []),
                                                       "expected_source_functions": []}})
            except (OSError, ValueError):
                entry["build_status"] = "FAILED"
                entry["identity"] = None
                entry["ground_truth"] = None
                entry["closure"] = "Review the toolchain, compiler and independent static mapping checks."
    (work / "workspace/fixtures/manifest-part02.json").write_text(json.dumps(manifest), encoding="ascii")
    return matrix


def _environment():
    paths = {"cpu_quota": "/sys/fs/cgroup/cpu.max", "memory_limit": "/sys/fs/cgroup/memory.max"}
    groups = {key: Path(path).read_text().strip() if Path(path).is_file() else None for key, path in paths.items()}
    cpuinfo = Path("/proc/cpuinfo").read_text()
    model = next((line.split(":", 1)[1].strip() for line in cpuinfo.splitlines() if line.startswith("model name")), None)
    return {"os": platform.freedesktop_os_release().get("PRETTY_NAME"), "kernel": platform.release(),
            "machine": platform.machine(), "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "compiler": tool("gcc", "--version", cwd=ROOT).splitlines()[0],
            "gnu_reference": tool("readelf", "--version", cwd=ROOT).splitlines()[0],
            "ghidra": GHIDRA_VERSION, "java": JAVA_RUNTIME,
            "packages": {name: version(name) for name in ("lief", "capstone", "networkx")},
            "affinity_cpu_count": len(os.sched_getaffinity(0)), "cpu_model": model, **groups,
            "filesystem": tool("stat", "-f", "-c", "%T", ".", cwd=ROOT).strip()}


def _run(store, config, tools, entry, index):
    started = time.monotonic()
    run_id = store.submit(entry["id"], config)
    observations = {}
    row = run_next(store, toolchain=tools, run_id=run_id, observations=observations)
    elapsed = round(time.monotonic() - started, 6)
    if row is None or row.get("run_id") != run_id:
        raise RuntimeError("benchmark job was not claimed")
    result = {"run_id": run_id, "kind": "cold" if index == 0 else "warm", "wall_seconds": elapsed,
              "status": row["status"], "reason": row["reason_code"], "config_sha256": row["config_hash"],
              "peak_rss_bytes": observations.get("peak_rss_bytes"), "input_bytes": row["size_bytes"],
              "output_bytes": None, "payload_sha256": None, "accuracy": None}
    if row["status"] in {"PARTIAL", "SUCCESS"}:
        assert row["binary_id"] == "sha256:" + entry["identity"]["sha256"]
        with verified_input(store.repository, row):
            bundle = store.read_result(run_id)
        result["output_bytes"] = sum(map(len, bundle.values()))
        result["payload_sha256"] = json.loads(bundle["function-features.json"])["payload_sha256"]
        result["accuracy"] = evaluate(entry["ground_truth"], json.loads(bundle["analysis.json"]))
    return result


def aggregate(runs):
    warm = [r["wall_seconds"] for r in runs if r["kind"] == "warm"]
    measurements = [r["peak_rss_bytes"] for r in runs if r["peak_rss_bytes"] is not None]
    timeouts = sum(r["status"] == "TIMEOUT" for r in runs)
    return {"completed": len(runs), "unexecuted": 4 - len(runs),
            "median_warm_seconds": statistics.median(warm) if warm else None,
            "maximum_seconds": max((r["wall_seconds"] for r in runs), default=None),
            "peak_sampled_rss_bytes": max(measurements, default=None), "timeouts": timeouts,
            "failures": sum(r["status"] in {"FAILED", "REJECTED"} for r in runs),
            "timeout_rate": timeouts / len(runs) if runs else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-home", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    args = parser.parse_args()
    tools = GhidraToolchain(args.ghidra_home.absolute(), args.java_home.absolute())
    tools.validate()
    base = ROOT / "workspace/part14"
    base.mkdir(mode=0o700, exist_ok=True)
    work = Path(mkdtemp(prefix="benchmark-", dir=base))
    for path in ("fixtures/src", "schemas", "workspace/fixtures"):
        (work / path).mkdir(parents=True)
    for path in ("fixtures/manifest.schema.json", "schemas/analysis-v1.json"):
        shutil.copyfile(ROOT / path, work / path)
    config = load_config(ROOT / "configs/default.toml")
    schema = json.loads((ROOT / "schemas/benchmark-v1.json").read_bytes())
    validator = Draft202012Validator(schema, registry=Registry())
    Draft202012Validator.check_schema(schema)
    document = {"schema_version": "1.0.0", "environment": _environment(), "builds": _build(work),
                "sampling": "guardian RSS; first run cold by order, no cache eviction; fresh processes for all runs"}

    def checkpoint():
        validator.validate(document)
        temporary = work / "benchmark.tmp"
        temporary.write_text(json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n", encoding="ascii")
        temporary.replace(work / "benchmark.json")

    checkpoint()
    print(str(work.relative_to(ROOT)), flush=True)
    store = JobStore(work)
    for entry in document["builds"]:
        if entry["build_status"] != "PASS":
            continue
        for index in range(4):
            row = _run(store, config, tools, entry, index)
            entry["runs"].append(row)
            entry["performance"] = aggregate(entry["runs"])
            checkpoint()
            print(entry["id"], row["kind"], row["status"], row["wall_seconds"], flush=True)
    return int(any(entry["build_status"] == "FAILED" or any(
        run["status"] not in {"PARTIAL", "SUCCESS"} for run in entry["runs"]
    ) for entry in document["builds"]))


if __name__ == "__main__":
    sys.exit(main())
