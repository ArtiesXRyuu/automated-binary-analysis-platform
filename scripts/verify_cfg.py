"""Verify bounded CFGs on the three approved ELF snapshots against read-only references."""

import argparse
import json
import os
import re
from collections import Counter
from pathlib import Path

from scripts.verify_disassembly import _objdump_rows
from scripts.verify_elf_metadata import FIXTURES, ROOT, compare, run
from src.binarylab.adapters.ghidra_process import GhidraToolchain
from src.binarylab.cfg import analyze_snapshot
from src.binarylab.config import load_config
from src.binarylab.ingest import ingest_fixture, open_verified_snapshot

_KNOWN = {"classify", "sum_small"}


def _reference(fixture, fd, name, graph, delta):
    output, stderr, status = run(("objdump", "-d", "-w", f"--disassemble={name}"), fd)
    compare(fixture, f"{name} objdump status", (stderr, status), ("", 0))
    instructions = _objdump_rows(output)
    by_address = {start: (size, mnemonic) for start, size, mnemonic, _ in instructions}
    jump_targets = {int(site, 16): int(target, 16) for site, target in re.findall(
        r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2}\s+)+j[a-z]+\s+([0-9a-f]+)\s+<", output, re.MULTILINE,
    )}
    for block in graph["blocks"]:
        for region in block["ranges"]:
            normalized = region["normalized_span"]
            start = int(normalized["start"]["value"], 16)
            end = start + normalized["size_bytes"]
            compare(fixture, f"{name} starts at decoded instruction", start in by_address, True)
            while start < end:
                start += by_address[start][0]
            compare(fixture, f"{name} ends at decoded boundary", start, end)
    expected = {(site, "branch", target) for site, target in jump_targets.items()}
    expected |= {(site, "fallthrough", site + by_address[site][0])
                 for site in jump_targets if by_address[site][1] != "jmp"}
    observed = set()
    for edge in graph["edges"]:
        if edge["classification"] != "internal":
            continue
        site = int(edge["evidence_address"]["value"], 16)
        target = int(edge["program_reference"]["value"], 16) - delta
        if edge["kind"] == "fallthrough":
            compare(fixture, f"{name} fallthrough address at {site:#x}", target, site + by_address[site][0])
        if edge["kind"] == "branch" or site in jump_targets:
            observed.add((site, edge["kind"], target))
    compare(fixture, f"{name} jump and conditional fallthrough evidence", observed, expected)
    compare(fixture, f"{name} graph status", graph["status"], "COMPLETE")
    compare(fixture, f"{name} cycle", graph["metrics"]["has_cycle"], name == "sum_small")
    if name == "classify":
        compare(fixture, "classify conditional site count", sum(kind == "fallthrough" for _, kind, _ in observed), 2)
    return {
        "instructions": len(instructions), "matched_block_boundaries": len(graph["blocks"]),
        "matched_transfers": [{"site": hex(site), "kind": kind, "target": hex(target)}
                              for site, kind, target in sorted(observed)],
    }


def verify(fixture, config, toolchain, output_directory):
    evidence = ingest_fixture(fixture, repository=ROOT, config=config)
    with open_verified_snapshot(evidence, repository=ROOT, config=config) as fd:
        original = os.fstat(fd)
        document = analyze_snapshot(evidence, repository=ROOT, config=config, toolchain=toolchain)
        cfg = document["extensions"]["binarylab.cfg"]
        ghidra = document["extensions"]["binarylab.ghidra"]
        graphs = {graph["function_id"]: graph for graph in cfg["graphs"]}
        functions = {row["name"]: row for row in document["functions"] if row["name"] in _KNOWN}
        reference = {}
        if fixture == "score-elf-o0":
            output, diagnostic, status = run(("nm", "-S", "--defined-only"), fd)
            compare(fixture, "nm status", (diagnostic, status), ("", 0))
            symbols = {name: hex(int(entry, 16)) for entry, name in re.findall(
                r"^([0-9a-f]+) +[0-9a-f]+ +[tT] +(\w+)$", output, re.MULTILINE,
            ) if name in _KNOWN}
            compare(fixture, "nm symbols", set(symbols), _KNOWN)
            compare(fixture, "function entries", {key: row["entry"]["value"] for key, row in functions.items()}, symbols)
            for name in sorted(functions):
                graph = graphs[functions[name]["id"]]
                reference[name] = _reference(fixture, fd, name, graph, ghidra["program_to_normalized_delta"])
        if fixture == "score-elf-stripped":
            compare(fixture, "known source identities", functions, {})
        with open_verified_snapshot(evidence, repository=ROOT, config=config) as checked:
            compare(fixture, "snapshot inode identity", os.path.samestat(original, os.fstat(checked)), True)
    counts = Counter(edge["classification"] for graph in graphs.values() for edge in graph["edges"])
    (output_directory / f"{fixture}.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    return {
        "fixture": fixture, "binary_id": evidence.binary_id, "size_bytes": evidence.size_bytes,
        "snapshot_reverified": True, "ghidra": ghidra["engine_version"], "java": ghidra["java_runtime"],
        "networkx": cfg["networkx_version"], "export_version": cfg["export_version"],
        "observed_functions": ghidra["observed_function_count"], "normalized_functions": len(document["functions"]),
        "observed_blocks": cfg["observed_blocks"], "verified_blocks": sum(g["metrics"]["nodes"] for g in graphs.values()),
        "exported_edge_records": cfg["exported_edge_records"], "edge_classifications": dict(sorted(counts.items())),
        "exact_duplicates": cfg["exact_duplicate_edges"], "graph_status": dict(Counter(g["status"] for g in graphs.values())),
        "function_metrics": {name: {"identity": row["id"], "entry": row["entry"]["value"],
                                    "metrics": graphs[row["id"]]["metrics"], "complexity": graphs[row["id"]]["complexity"]}
                             for name, row in sorted(functions.items())},
        "reference": reference, "cfg_budget_reached": cfg["export_limited"], "disassembly_matches": sum(
            len(row["matched"]) for row in ghidra["comparisons"]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-home", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    args = parser.parse_args()
    toolchain = GhidraToolchain(args.ghidra_home.resolve(), args.java_home.resolve())
    config = load_config(ROOT / "configs/default.toml")
    output_directory = ROOT / "workspace/part09-cfg"
    output_directory.mkdir(mode=0o700, exist_ok=True)
    versions = {tool: run((tool, "--version"))[0].splitlines()[0] for tool in ("nm", "objdump")}
    print(json.dumps({"tools": versions, "fixtures": [verify(f, config, toolchain, output_directory) for f in FIXTURES]},
                     indent=2))


if __name__ == "__main__":
    main()
