"""Measure local headless function exports and independent ELF symbol comparisons."""

import argparse
import json
import os
import re
from pathlib import Path

from scripts.verify_elf_metadata import FIXTURES, ROOT, compare, run
from src.binarylab.adapters.ghidra_process import GhidraToolchain
from src.binarylab.config import load_config
from src.binarylab.ghidra import analyze_snapshot
from src.binarylab.ingest import ingest_fixture, open_verified_snapshot

NAMES = {"classify", "sum_small", "main"}


def verify(fixture, config, toolchain, output_directory):
    evidence = ingest_fixture(fixture, repository=ROOT, config=config)
    with open_verified_snapshot(evidence, repository=ROOT, config=config) as fd:
        original = os.fstat(fd)
        document = analyze_snapshot(evidence, repository=ROOT, config=config, toolchain=toolchain)
        text, stderr, status = run(("nm", "-S", "--defined-only"), fd)
        if stderr and not stderr.strip().endswith(": no symbols"):
            raise ValueError(f"{fixture}: unexpected nm diagnostic")
        with open_verified_snapshot(evidence, repository=ROOT, config=config) as checked:
            compare(fixture, "snapshot identity", os.path.samestat(original, os.fstat(checked)), True)
    extension = document["extensions"]["binarylab.ghidra"]
    symbols = {name: hex(int(address, 16)) for address, _, name in re.findall(
        r"^([a-f0-9]+) +([a-f0-9]+) +[tT] +(\w+)$", text, re.MULTILINE,
    ) if name in NAMES}
    observed = {row["name"]: row["entry"]["value"] for row in document["functions"] if row["name"] in NAMES}
    if fixture == "score-elf-o0":
        compare(fixture, "known reference symbols", set(symbols), NAMES)
        compare(fixture, "known function entries", observed, symbols)
    if fixture == "score-elf-stripped":
        compare(fixture, "stripped source identities", observed, {})
    (output_directory / f"{fixture}.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    counts = {key: sum(len(row[key]) for row in extension["comparisons"])
              for key in ("matched", "missing", "extra", "divergent")}
    details = extension["function_details"]
    external = sum(row["external"] for row in details)
    unresolved = sum(row["interpretation"] == "mapping_unresolved" for row in details)
    compare(fixture, "function reconciliation", len(document["functions"]) + external + unresolved, len(details))
    return {
        "fixture": fixture, "size_bytes": evidence.size_bytes, "binary_id": evidence.binary_id, "run_id": evidence.run_id,
        "snapshot_reverified": True, "reference_entries": symbols, "observed_entries": observed, "nm_exit": status,
        "external": external, "unresolved": unresolved,
        "normalized_thunks": sum(row["thunk"] and row["interpretation"] == "analysis_candidate" for row in details),
        "unresolved_thunks": sum(row["thunk"] and row["interpretation"] == "mapping_unresolved" for row in details),
        "observed_functions": extension["observed_function_count"], "normalized_functions": len(document["functions"]),
        "coverage": extension["coverage"], "engine": extension["engine_version"], "java": extension["java_runtime"],
        "language": extension["language"], "compiler": extension["compiler"], "loader": extension["loader"],
        "image_base": extension["image_base"], "address_delta": extension["program_to_normalized_delta"],
        "analysis_finished": extension["analysis_status"], "export_complete": extension["export_complete"],
        "java_heap_max_bytes": extension["java_heap_max_bytes"],
        "java_available_processors": extension["java_available_processors"],
        "execution": extension["execution"], "comparison_status": extension["comparison_status"], "comparison": counts,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-home", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    args = parser.parse_args()
    toolchain = GhidraToolchain(args.ghidra_home.resolve(), args.java_home.resolve())
    config = load_config(ROOT / "configs/default.toml")
    output_directory = ROOT / "workspace/part08-ghidra"
    output_directory.mkdir(mode=0o700, exist_ok=True)
    records = [verify(name, config, toolchain, output_directory) for name in FIXTURES]
    version = run(("nm", "--version"))[0].splitlines()[0]
    print(json.dumps({"reference": version, "environment": "development", "fixtures": records}, indent=2))


if __name__ == "__main__":
    main()
