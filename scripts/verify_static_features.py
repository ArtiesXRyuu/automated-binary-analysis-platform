"""Check Part 06 static feature evidence against GNU readelf and byte counts."""

import json
import math
import os
import re

from scripts.verify_elf_metadata import (
    FIXTURES,
    ROOT,
    compare,
    compare_sections,
    run,
)
from src.binarylab.config import load_config
from src.binarylab.features import analyze_snapshot
from src.binarylab.ingest import ingest_fixture, open_verified_snapshot

COMMANDS = (("readelf", "-d", "-W"), ("readelf", "--dyn-syms", "-W"),
            ("readelf", "-S", "-W"), ("readelf", "-l", "-W"))


def read_symbols(output):
    records = []
    types = {"NOTYPE", "OBJECT", "FUNC", "TLS", "IFUNC"}
    for line in output.splitlines():
        fields = line.split(maxsplit=7)
        if len(fields) < 7 or not re.fullmatch(r"\d+:", fields[0]):
            continue
        index, _, _, kind, binding, visibility, section, *text = fields
        if index == "0:" or binding not in {"GLOBAL", "WEAK", "UNIQUE"}:
            continue
        if visibility not in {"DEFAULT", "PROTECTED"} or kind not in types:
            continue
        name, separator, version = re.sub(r"\s+\(\d+\)$", "", text[0] if text else "").partition("@")
        records.append(("import" if section == "UND" else "export", name or None,
                        version.lstrip("@") if separator else None, binding, visibility, kind))
    return sorted(records)


def verify_dependencies(fixture, extension, dynamic, symbols):
    needed = re.findall(r"\(NEEDED\).*\[([^\]]+)\]", dynamic)
    records = extension["records"]
    compare(fixture, "DT_NEEDED", sorted(r["library"][0] for r in records if r["kind"] == "library"),
            sorted(needed))
    computed = []
    for row in records:
        if row["kind"] == "library":
            continue
        symbol = row["elf_symbol"]
        compare(fixture, "ELF symbol library", row["library"], None)
        computed.append((row["kind"], row["symbol"][0], row["version"][0] if row["version"] else None,
                         symbol["binding"].removeprefix("GNU_"), symbol["visibility"],
                         symbol["type"].removeprefix("GNU_")))
    reference = read_symbols(symbols)
    compare(fixture, "dynamic symbol roles and versions", sorted(computed), reference)
    return {"needed": needed, "dynamic_symbols": reference, "counts": extension["observed_counts"]}


def section_and_entropy(fixture, document, extension, fd, total, output):
    elf = document["extensions"]["binarylab.elf"]
    rows = compare_sections(fixture, document, elf, output)
    flags = []
    for index, columns in re.findall(r"^\s*\[\s*(\d+)\]\s+(.*)$", output, re.MULTILINE):
        columns = columns.split()
        flags.append("".join(columns[6 if index != "0" else 5:-3]))
    features = {(f["name"], f["subject_id"]): f for f in document["features"]}
    samples = {f["subject_id"]: f for f in extension["features"] if f["name"] == "section-entropy"}
    measurements = []
    remaining = total
    for row, flag in zip(rows, flags, strict=True):
        sid = f"elf-section-{row['index']}"
        expected = [name for letter, name in (("A", "read"), ("W", "write"), ("X", "execute"))
                    if "A" in flag and letter in flag]
        compare(fixture, f"{sid} permissions", features["section-permissions", sid]["value"], expected)
        size, start = row["size"], int(row["offset"], 16)
        measured = None
        sample_bytes = 0
        if row["kind"] not in {"SHT_NULL", "SHT_NOBITS"} and 0 < size <= remaining:
            if not 0 <= start <= total or size > total - start:
                raise ValueError(f"{fixture}: reference section outside the verified file")
            data = os.pread(fd, size, start)
            compare(fixture, f"{sid} bytes read", len(data), size)
            counts = [data.count(bytes((symbol,))) for symbol in set(data)]
            measured = math.log2(size) - math.fsum(count * math.log2(count) for count in counts) / size
            sample_bytes = size
            remaining -= size
        compare(fixture, f"{sid} sample bytes", samples[sid]["sample_bytes"], sample_bytes)
        value = features["section-entropy", sid]["value"]
        if measured is None:
            compare(fixture, f"{sid} entropy", value, None)
        elif value is None or not math.isclose(value, measured, abs_tol=1e-12, rel_tol=0):
            raise ValueError(f"{fixture}: {sid} entropy differs from reference")
        measurements.append({"id": sid, "name": row["name"], "permissions": expected,
                             "entropy": measured, "size": size, "sample_bytes": sample_bytes})
    return measurements


def segment_permissions(fixture, document, output):
    rows = []
    for line in output.splitlines():
        if not re.match(r"^  \w+\s+0x[\da-f]+\s+0x", line):
            continue
        kind, _, _, _, _, _, *flags, _ = line.split()
        flag = "".join(flags)
        permissions = None if kind == "NULL" else [
            name for letter, name in (("R", "read"), ("W", "write"), ("E", "execute")) if letter in flag
        ]
        rows.append((f"PT_{kind}", permissions))
    compare(fixture, "segment kinds", [s["kind"] for s in document["segments"]], [r[0] for r in rows])
    compare(fixture, "segment permissions",
            [f["value"] for f in document["features"] if f["name"] == "segment-permissions"],
            [r[1] for r in rows])
    return [r[1] for r in rows]


def verify(fixture, config):
    evidence = ingest_fixture(fixture, repository=ROOT, config=config)
    with open_verified_snapshot(evidence, repository=ROOT, config=config) as fd:
        original = os.fstat(fd)
        result = analyze_snapshot(evidence, repository=ROOT, config=config)
        extension = result["extensions"]["binarylab.static_features"]
        commands = [run(command, fd) for command in COMMANDS]
        for _, stderr, _ in commands:
            if stderr:
                raise ValueError(f"{fixture}: unexpected readelf diagnostic")
        dynamic, symbols, sections, segments = (x[0] for x in commands)
        links = verify_dependencies(fixture, extension, dynamic, symbols)
        measures = section_and_entropy(fixture, result, extension, fd, evidence.size_bytes, sections)
        permissions = segment_permissions(fixture, result, segments)
        snapshot = os.pread(fd, evidence.size_bytes, 0)
        compare(fixture, "marker reference bytes read", len(snapshot), evidence.size_bytes)
        markers = {name: len(re.findall(name.encode("ascii"), snapshot))
                   for name in ("BINARYLAB_DEMO_V1", "SCORE_FIXTURE")}
        compare(fixture, "fixed marker counts", extension["marker_counts"], markers)
        with open_verified_snapshot(evidence, repository=ROOT, config=config) as checked:
            compare(fixture, "snapshot inode", os.path.samestat(original, os.fstat(checked)), True)
    return {
        "fixture": fixture, "run_id": evidence.run_id, "binary_id": evidence.binary_id,
        "config_sha256": evidence.config_sha256, "size_bytes": evidence.size_bytes,
        "linkage": links, "sections": measures, "segment_permissions": permissions,
        "marker_counts": extension["marker_counts"], "snapshot_reverified": True,
        "commands": [{"args": [*command, "<verified-snapshot-fd>"], "exit": response[2]}
                     for command, response in zip(COMMANDS, commands, strict=True)],
    }


def main():
    config = load_config(ROOT / "configs/default.toml")
    version = run(("readelf", "--version"))[0].splitlines()[0]
    print(json.dumps({"reference": version, "fixtures": [verify(fixture, config) for fixture in FIXTURES]}, indent=2))


if __name__ == "__main__":
    main()
