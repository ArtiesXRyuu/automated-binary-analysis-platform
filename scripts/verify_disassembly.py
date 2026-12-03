"""Compare approved ELF code ranges and Capstone output with bounded GNU references."""

import json
import os
import re

from scripts.verify_elf_metadata import FIXTURES, ROOT, compare, run
from src.binarylab.config import load_config
from src.binarylab.disassembly import analyze_snapshot
from src.binarylab.ingest import ingest_fixture, open_verified_snapshot

_NAMES = {"classify", "sum_small", "main"}
_ALIASES = {"retq": "ret", "sal": "shl", "movabs": "mov"}


def _mnemonic(value: str) -> str:
    return _ALIASES.get(value.lower(), value.lower())


def _objdump_rows(output: str) -> list[tuple[int, int, str, str]]:
    rows = []
    for line in output.splitlines():
        match = re.fullmatch(r"[ \t]*([a-f0-9]+):[ \t]+((?:[a-f0-9]{2}[ \t]+)+)([a-z][a-z0-9]*)\b.*", line)
        if match:
            address, data, mnemonic = match.groups()
            rows.append((int(address, 16), len(data.split()), _mnemonic(mnemonic), "".join(data.split())))
    return rows


def verify_fixture(fixture: str, config: dict) -> dict:
    evidence = ingest_fixture(fixture, repository=ROOT, config=config)
    with open_verified_snapshot(evidence, repository=ROOT, config=config) as fd:
        original = os.fstat(fd)
        document = analyze_snapshot(evidence, repository=ROOT, config=config)
        extension = document["extensions"]["binarylab.disassembly"]
        output, stderr, status = run(("nm", "-S", "--defined-only"), fd)
        if stderr and not stderr.strip().endswith(": no symbols"):
            raise ValueError(f"{fixture}: unexpected nm diagnostic")
        symbols = {name: (int(start, 16), int(size, 16))
                   for start, size, name in re.findall(r"^([a-f0-9]+) +([a-f0-9]+) +[tT] +(\w+)$",
                                                       output, re.MULTILINE)
                   if name in _NAMES}
        compare(fixture, "independent symbols", {record["symbol"] for record in extension["ranges"]}, set(symbols))
        records = []
        for record in extension["ranges"]:
            name = record["symbol"]
            start, size = symbols[name]
            compare(fixture, f"{name} address", int(record["requested_start"]["value"], 16), start)
            compare(fixture, f"{name} length", record["requested_bytes"], size)
            command = ("objdump", "-d", "-w", "-M", "intel", f"--start-address={start:#x}",
                       f"--stop-address={start + size:#x}")
            reference, diagnostic, code = run(command, fd)
            if diagnostic:
                raise ValueError(f"{fixture}: unexpected objdump diagnostic")
            observed = [(int(row["address"]["value"], 16), row["size_bytes"], _mnemonic(row["mnemonic"]),
                         row["bytes_hex"])
                        for row in record["instructions"]]
            reference_rows = _objdump_rows(reference)
            compare(fixture, f"{name} status", record["status"], "COMPLETE")
            compare(fixture, f"{name} address/size/mnemonic/bytes", observed, reference_rows)
            records.append({
                "symbol": name, "start": hex(start), "file_offset": record["file_offset"]["value"],
                "size": size, "decoded_bytes": record["decoded_bytes"], "instructions": len(observed),
                "status": record["status"], "objdump_status": code, "matched_instructions": len(observed),
            })
        with open_verified_snapshot(evidence, repository=ROOT, config=config) as checked:
            compare(fixture, "snapshot identity", os.path.samestat(original, os.fstat(checked)), True)
    return {
        "fixture": fixture, "run_id": evidence.run_id, "binary_id": evidence.binary_id,
        "size_bytes": evidence.size_bytes, "config_sha256": evidence.config_sha256,
        "nm_status": status, "nm_no_symbols": bool(stderr), "ranges": records,
        "status": extension["status"], "reason": extension["reason"],
        "unavailable_ranges": extension["unavailable_ranges"], "snapshot_reverified": True,
    }


def main():
    config = load_config(ROOT / "configs/default.toml")
    versions = {tool: run((tool, "--version"))[0].splitlines()[0] for tool in ("nm", "objdump", "readelf")}
    print(json.dumps({"tools": versions, "fixtures": [verify_fixture(name, config) for name in FIXTURES]}, indent=2))


if __name__ == "__main__":
    main()
