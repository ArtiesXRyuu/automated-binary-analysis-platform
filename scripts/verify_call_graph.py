"""Verify approved static call-site and reference evidence against GNU read-only tools."""

import argparse
import json
import os
import re
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.fixture import (
    build_tools,
    checked_path,
    digest_file,
    run_command,
    validate_manifest,
)
from scripts.verify_elf_metadata import FIXTURES, ROOT, compare, run
from src.binarylab.adapters.ghidra_process import GhidraToolchain
from src.binarylab.call_graph import analyze_snapshot
from src.binarylab.config import config_sha256, load_config
from src.binarylab.ingest import ingest_fixture, open_verified_snapshot

_SOURCE = Path("fixtures/src/call_graph.c")
_SOURCE_SHA256 = "84446eb4e6271aec8c655231ab4c7473f51781c235f52c3935bfb16629474722"
_CONTROL = "call-graph-elf-control"
_FLAGS = ("-O0", "-g", "-fno-optimize-sibling-calls")
_DEBUG_MAP = "-fdebug-prefix-map={root}=."
_EXPECTED = {"score-elf-o0": {"main": {"classify": 1, "sum_small": 1}},
             _CONTROL: {"accumulate": {"accumulate": 1}, "main": {"accumulate": 2, "invoke": 1}}}


def _build_control(workspace, config, log_path):
    compiler = build_tools("elf")["cc"]
    log = []
    for file in (_SOURCE, Path("fixtures/manifest.schema.json"), Path("schemas/analysis-v1.json")):
        target = workspace / file
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(checked_path(ROOT, file, file=True), target)
    limit = config["limits"]["file_bytes"]
    digest, _ = digest_file(workspace / _SOURCE, limit)
    compare(_CONTROL, "approved source SHA-256", digest, _SOURCE_SHA256)
    output = Path("workspace/fixtures/call-graph-control")
    (workspace / output.parent).mkdir(parents=True)
    try:
        target = run_command([compiler, "-dumpmachine"], workspace, log).strip()
        if not re.fullmatch(r"x86_64-[\w.-]*linux[\w.-]*", target):
            raise ValueError("control compiler must target x86-64 Linux")
        version = run_command([compiler, "--version"], workspace, log).splitlines()[0]
        debug_map = _DEBUG_MAP.format(root=workspace.resolve())
        run_command([compiler, "-v", *_FLAGS, debug_map, str(_SOURCE), "-o", str(output)], workspace, log)
    finally:
        log_path.write_text(json.dumps(log, indent=2), encoding="utf-8")
    digest, size = digest_file(checked_path(workspace, output, file=True), limit)
    manifest = {
        "schema_version": "1.0.0", "fixtures": [{
            "id": _CONTROL, "path": str(output), "expected_size": size, "expected_sha256": digest,
            "format": "ELF64", "architecture": "x86_64", "platform": "linux",
            "authorization": {"kind": "self_authored", "reference": "Part 10 approved educational recursion control"},
            "source": {"path": str(_SOURCE), "sha256": _SOURCE_SHA256},
            "build": {"compiler": Path(compiler).name, "compiler_version": version,
                      "flags": [*_FLAGS, _DEBUG_MAP.format(root="<build-root>")],
                      "expected_source_functions": ["accumulate", "invoke", "main"]},
        }],
    }
    validate_manifest(manifest, workspace)
    (workspace / output.parent / "manifest-part02.json").write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def _gnu_disassembly(fd, fixture, caller):
    output, diagnostic, status = run(("objdump", "-d", "-w", "-M", "intel", f"--disassemble={caller}"), fd)
    compare(fixture, "GNU disassembly", (diagnostic, status), ("", 0))
    return output


def _gnu_calls(fd, fixture, caller):
    output = _gnu_disassembly(fd, fixture, caller)
    return [(int(site, 16), int(target, 16)) for site, target in re.findall(
        r"^\s*([a-f0-9]+):\s+(?:[a-f0-9]{2}\s+)+call\s+([a-f0-9]+)\s+<", output, re.MULTILINE)]


def _verify_named(fd, fixture, document):
    output, stderr, status = run(("nm", "-S", "--defined-only"), fd)
    compare(fixture, "GNU symbol lookup", (stderr, status), ("", 0))
    symbols = {name: int(site, 16) for site, name in re.findall(
        r"^([a-f0-9]+) +[a-f0-9]+ +[tT] +(\w+)$", output, re.MULTILINE)}
    functions = {item["name"]: item for item in document["functions"]}
    expected = _EXPECTED[fixture]
    checked = []
    for caller, targets in expected.items():
        compare(fixture, f"{caller} entry", int(functions[caller]["entry"]["value"], 16), symbols[caller])
        direct_sites = _gnu_calls(fd, fixture, caller)
        for callee, count in targets.items():
            target = symbols[callee]
            compare(fixture, f"{callee} entry", int(functions[callee]["entry"]["value"], 16), target)
            reference = {site for site, destination in direct_sites if destination == target}
            observed = {int(item["site"]["value"], 16) for item in document["calls"]
                        if item["caller_id"] == functions[caller]["id"] and item["callee_id"] == functions[callee]["id"]
                        and item["kind"] == "direct" and int(item["target"]["value"], 16) == target}
            compare(fixture, f"{caller} -> {callee} count", len(reference), count)
            compare(fixture, f"{caller} -> {callee} sites", observed, reference)
            checked.append({"caller": caller, "callee": callee, "target": hex(target),
                            "sites": [hex(site) for site in sorted(observed)]})
    return checked


def _verify_callback(fd, fixture, document):
    output = _gnu_disassembly(fd, fixture, "invoke")
    sites = {int(site, 16) for site, operand in re.findall(
        r"^\s*([a-f0-9]+):\s+(?:[a-f0-9]{2}\s+)+call\s+([^\n]+)", output, re.MULTILINE)
             if re.fullmatch(r"(?:r(?:ax|bx|cx|dx|si|di|bp|sp|[89]|1[0-5]))", operand.strip())
             or "[" in operand.partition("#")[0]}
    functions = {item["id"]: item["name"] for item in document["functions"]}
    graph = document["extensions"]["binarylab.call_graph"]
    observed = {int(item["site"]["value"], 16) for item in graph["calls"]
                if functions[item["caller_id"]] == "invoke" and item["kind"] == "indirect"
                and item["resolution"] == "unresolved" and item["callee_id"] is None and item["target"] is None}
    compare(fixture, "GNU unresolved callback site count", len(sites), 1)
    compare(fixture, "GNU unresolved callback site", observed, sites)
    return [hex(site) for site in sorted(sites)]


def verify(fixture, repository, config, toolchain, output):
    evidence = ingest_fixture(fixture, repository=repository, config=config)
    with open_verified_snapshot(evidence, repository=repository, config=config) as fd:
        original = os.fstat(fd)
        document = analyze_snapshot(evidence, repository=repository, config=config, toolchain=toolchain)
        comparison = _verify_named(fd, fixture, document) if fixture in _EXPECTED else []
        callback = _verify_callback(fd, fixture, document) if fixture == _CONTROL else []
        with open_verified_snapshot(evidence, repository=repository, config=config) as checked:
            compare(fixture, "snapshot inode", os.path.samestat(original, os.fstat(checked)), True)
    graph = document["extensions"]["binarylab.call_graph"]
    functions = {item["id"]: item["name"] for item in document["functions"]}
    if fixture == "score-elf-stripped":
        compare(fixture, "stripped symbol attribution", {"classify", "sum_small", "main"} & set(functions.values()),
                set())
    if fixture == _CONTROL:
        compare(fixture, "recursion pair", graph["metrics"]["recursion_self_edges"], 1)
    call_ids = {row["xref_id"] for row in graph["calls"]}
    compare(fixture, "call and other reference separation",
            call_ids, {row["id"] for row in graph["xrefs"] if row["kind"] == "call"})
    compare(fixture, "snapshot configuration", document["config_sha256"], config_sha256(config))
    compare(fixture, "snapshot binary identity", document["binary_id"], evidence.binary_id)
    (output / f"{fixture}.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    return {
        "fixture": fixture, "binary_id": evidence.binary_id, "size_bytes": evidence.size_bytes,
        "snapshot_reverified": True, "function_categories": {
            kind: sum(node["category"] == kind for node in graph["nodes"])
            for kind in ("internal", "external", "unresolved")},
        "metrics": graph["metrics"], "coverage": graph["coverage"], "budget_limited": graph["budget_limited"],
        "exports": {key: graph[key] for key in ("cfg_edge_records", "reference_records", "unverified_source_records",
                                               "duplicate_reference_records", "listing_instructions")},
        "references": comparison, "unresolved_callback_sites": callback, "named_direct_calls": [
            {"caller": functions[item["caller_id"]], "callee": functions[item["callee_id"]],
             "site": item["site"]["value"]} for item in graph["calls"]
            if item["callee_id"] is not None and fixture != "score-elf-stripped"
            and functions[item["caller_id"]] in {"main", "classify", "sum_small"}],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-home", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    args = parser.parse_args()
    tools = GhidraToolchain(args.ghidra_home.resolve(), args.java_home.resolve())
    config = load_config(ROOT / "configs/default.toml")
    output = ROOT / "workspace/part10-call-graph"
    output.mkdir(mode=0o700, exist_ok=True)
    records = [verify(fixture, ROOT, config, tools, output) for fixture in FIXTURES]
    with TemporaryDirectory(prefix="part10-control-", dir=output) as directory:
        control = Path(directory)
        manifest = _build_control(control, config, output / "control-build.json")
        records.append(verify(_CONTROL, control, config, tools, output))
    versions = {tool: run((tool, "--version"))[0].splitlines()[0] for tool in ("nm", "objdump")}
    print(json.dumps({"tools": versions, "fixtures": records, "control_manifest": manifest}, indent=2))


if __name__ == "__main__":
    main()
