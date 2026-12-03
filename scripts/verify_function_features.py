"""Verify feature exports on approved ELF snapshots and independent static references."""

import argparse
import json
import os
import re
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.verify_call_graph import _build_control, _verify_callback, _verify_named
from scripts.verify_disassembly import _mnemonic, _objdump_rows
from scripts.verify_elf_metadata import FIXTURES, ROOT, compare, run
from src.binarylab.adapters.ghidra_process import GhidraToolchain
from src.binarylab.call_graph import analyze_snapshot
from src.binarylab.config import load_config
from src.binarylab.function_features import (
    export_features,
    read_diffing_input,
    read_features,
    read_forensics_input,
)
from src.binarylab.ingest import ingest_fixture, open_verified_snapshot


def _instruction_reference(fd, fixture, document, functions):
    decoded = {}
    for region in document["extensions"]["binarylab.disassembly"]["ranges"]:
        start = region["requested_start"]["value"]
        end = region["requested_end"]["value"]
        reference, diagnostic, status = run(
            ("objdump", "-d", "-w", "-M", "intel", f"--start-address={start}", f"--stop-address={end}"), fd)
        compare(fixture, "GNU status", (diagnostic, status), ("", 0))
        instructions = region["instructions"]
        rows = [(int(row["address"]["value"], 16), row["size_bytes"], _mnemonic(row["mnemonic"]), row["bytes_hex"])
                for row in instructions]
        compare(fixture, f"{region['id']} GNU instruction tuples", rows, _objdump_rows(reference))
        for row in instructions:
            key = int(row["address"]["value"], 16)
            prior = decoded.setdefault(key, (row["size_bytes"], row["mnemonic"].lower()))
            compare(fixture, "overlapping selected instruction", prior, (row["size_bytes"], row["mnemonic"].lower()))
    observed = 0
    for item in functions:
        spans = [(int(part["start"]["value"], 16), part["size_bytes"]) for part in item["body_ranges"] or []]
        counts = Counter(mnemonic for ip, (size, mnemonic) in decoded.items()
                         if any(start <= ip and ip + size <= start + length for start, length in spans))
        feature = item["instructions"]
        compare(fixture, f"{item['core_id']} histogram", feature["histogram"], dict(counts) if counts else None)
        compare(fixture, f"{item['core_id']} count", feature["count"], counts.total() if counts else None)
        observed += counts.total()
    return observed


def _graph_reference(fixture, document, rows):
    edges = document["extensions"]["binarylab.cfg"]["graphs"]
    graphs = {row["function_id"]: row["metrics"] for row in edges}
    calls = document["extensions"]["binarylab.call_graph"]["calls"]
    for item in rows:
        key = item["core_id"]
        graph = item["cfg"]
        if graph["status"] != "UNKNOWN":
            compare(fixture, f"{key} CFG counts", (graph["nodes"], graph["edges"]),
                    (graphs[key]["nodes"], graphs[key]["unique_internal_edges"]))
        observed = [call for call in calls if call["caller_id"] == key]
        for kind in ("direct", "indirect", "unknown", "unresolved"):
            count = item["calls"][kind]
            if count is None:
                compare(fixture, f"{key} missing call observations", observed, [])
                continue
            expected = {call["site"]["value"] for call in observed
                        if (call["resolution"] == kind if kind == "unresolved" else call["kind"] == kind)}
            compare(fixture, f"{key} {kind} sites", count, len(expected))


def _verify(fixture, repository, config, toolchain, output, *, permutation=True):
    evidence = ingest_fixture(fixture, repository=repository, config=config)
    with open_verified_snapshot(evidence, repository=repository, config=config) as original:
        identity = os.fstat(original)
        raw = analyze_snapshot(evidence, repository=repository, config=config, toolchain=toolchain)
        encoded = json.dumps(raw, separators=(",", ":"), sort_keys=True).encode()
        result = export_features(encoded, evidence, repository=repository, config=config)
        features = read_features(result)
        functions = read_diffing_input(result)["functions"]
        module = read_forensics_input(result)["module"]
        measured = _instruction_reference(original, fixture, raw, functions)
        _graph_reference(fixture, raw, functions)
        if fixture in {"score-elf-o0", "call-graph-elf-control"}:
            _verify_named(original, fixture, raw)
        if fixture == "call-graph-elf-control":
            _verify_callback(original, fixture, raw)
        text, diagnostics, code = run(("readelf", "-n", "-W"), original)
        compare(fixture, "GNU build-ID status", (diagnostics, code), ("", 0))
        ids = set(re.findall(r"Build ID: ([0-9a-f]+)", text))
        observed = None if module["build_id"] is None else module["build_id"]["value"]
        compare(fixture, "GNU build ID", observed, next(iter(ids)) if len(ids) == 1 else None)
        if permutation:
            for key in ("functions", "calls", "xrefs", "cfgs", "engines", "sections", "segments", "limitations"):
                raw[key].reverse()
            for region in raw["extensions"]["binarylab.disassembly"]["ranges"]:
                region["instructions"].reverse()
            raw["extensions"]["binarylab.disassembly"]["ranges"].reverse()
            for graph in raw["extensions"]["binarylab.cfg"]["graphs"]:
                graph["edges"].reverse()
                graph["blocks"].reverse()
            raw["extensions"]["binarylab.cfg"]["graphs"].reverse()
            shuffled = export_features(json.dumps(raw).encode(), evidence, repository=repository, config=config)
            compare(fixture, "permuted evidence export", shuffled, result)
        with open_verified_snapshot(evidence, repository=repository, config=config) as current:
            compare(fixture, "snapshot inode", os.path.samestat(identity, os.fstat(current)), True)
    if output is not None:
        (output / f"{fixture}.json").write_bytes(result)
    return {
        "fixture": fixture, "binary_id": evidence.binary_id, "size_bytes": evidence.size_bytes,
        "build_id": observed, "run_id": evidence.run_id, "payload_sha256": features["payload_sha256"],
        "matched_instructions": measured, "status_counts": {
            metric: dict(Counter(row[metric]["status"] if metric else row["status"] for row in functions))
            for metric in ("instructions", "cfg", "calls", "")
        },
        "functions": [{key: item[key] for key in ("name", "entry", "instructions", "cfg", "calls")} for item in functions],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-home", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    args = parser.parse_args()
    chain = GhidraToolchain(args.ghidra_home.resolve(), args.java_home.resolve())
    config = load_config(ROOT / "configs/default.toml")
    output = ROOT / "workspace/part11-function-features"
    output.mkdir(mode=0o700, exist_ok=True)
    records = [_verify(fixture, ROOT, config, chain, output) for fixture in FIXTURES]
    with TemporaryDirectory(prefix="part11-control-", dir=output) as directory:
        repo = Path(directory)
        manifest = _build_control(repo, config, output / "control-build.json")
        records.append(_verify("call-graph-elf-control", repo, config, chain, output))
    with TemporaryDirectory(prefix="part11-repeat-", dir=output) as directory:
        repeat_output = Path(directory)
        repeated = _verify("score-elf-o0", ROOT, config, chain, repeat_output, permutation=False)
        first_payload = read_features((output / "score-elf-o0.json").read_bytes())["payload"]
        second_payload = read_features((repeat_output / "score-elf-o0.json").read_bytes())["payload"]
    compare("score-elf-o0", "repeated feature payload", second_payload, first_payload)
    compare("score-elf-o0", "repeated payload digest", repeated["payload_sha256"], records[0]["payload_sha256"])
    compare("score-elf-o0", "distinct runs", repeated["run_id"] != records[0]["run_id"], True)
    compare("score-elf-stripped", "same observed build ID", records[2]["build_id"], records[0]["build_id"])
    compare("score-elf-stripped", "build ID present", bool(records[2]["build_id"]), True)
    compare("score-elf-stripped", "different byte identity", records[2]["binary_id"] != records[0]["binary_id"], True)
    print(json.dumps({"fixtures": records, "control_manifest": manifest, "repeated_o0": {
        "run_id": repeated["run_id"], "payload_sha256": repeated["payload_sha256"]}}, indent=2))


if __name__ == "__main__":
    main()
