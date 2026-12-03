"""Compare Part 05 metadata for the three approved ELF fixtures against GNU tools."""

import json
import os
import re
import subprocess
from pathlib import Path

from src.binarylab.adapters._transport import (
    MAX_OUTPUT_BYTES,
    WorkerError,
    collect_output,
)
from src.binarylab.adapters.elf import analyze_snapshot
from src.binarylab.config import config_sha256, load_config
from src.binarylab.ingest import ingest_fixture, open_verified_snapshot

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ("score-elf-o0", "score-elf-o2", "score-elf-stripped")
COMMANDS = (("readelf", "-h", "-W"), ("readelf", "-l", "-W"), ("readelf", "-S", "-W"),
            ("readelf", "-d", "-W"), ("nm", "-n"))
SYMBOLS = {"classify", "sum_small", "main"}


def run(command, fd=None):
    # The references reopen the pinned snapshot descriptor. The caller's file name is unused.
    args = (*command, f"/proc/self/fd/{fd}") if fd is not None else command
    try:
        process = subprocess.Popen(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            pass_fds=() if fd is None else (fd,), env={"LC_ALL": "C", "PATH": os.defpath},
            start_new_session=True, close_fds=True,
        )
        stdout, stderr, status = collect_output(process, MAX_OUTPUT_BYTES, 10)
        if status:
            raise ValueError(f"REFERENCE_TOOL_EXIT_{status}")
        return stdout.decode("utf-8"), stderr.decode("utf-8"), status
    except WorkerError as error:
        raise ValueError("REFERENCE_" + error.code) from None


def compare(fixture, field, observed, reference):
    if observed != reference:
        raise ValueError(f"{fixture} {field}: adapter={observed!r}, reference={reference!r}")


def compare_headers(fixture, details, output):
    fields = dict(re.findall(r"^\s+([^:\n]+):[ \t]+([^\n]+)", output, re.MULTILINE))

    def number(name):
        return int(fields[name].split()[0], 0)

    reference = {
        "class": fields["Class"],
        "encoding": fields["Data"],
        "machine": fields["Machine"],
        "object_type": fields["Type"].split()[0],
        "entry": hex(number("Entry point address")),
        "program_count": number("Number of program headers"),
        "program_offset": number("Start of program headers"),
        "program_entry_size": number("Size of program headers"),
        "section_count": number("Number of section headers"),
        "section_offset": number("Start of section headers"),
        "section_entry_size": number("Size of section headers"),
        "section_name_index": number("Section header string table index"),
        "header_size": number("Size of this header"),
        "version": number("Version"),
        "identity_version": int(fields["Magic"].split()[6], 16),
        "flags": number("Flags"),
    }
    programs, sections = details["program_headers"], details["section_headers"]
    observed = {
        "class": details["elf_class"],
        "encoding": "2's complement, little endian" if details["endianness"] == "little" else None,
        "machine": "Advanced Micro Devices X86-64" if details["machine"] == 62 else None,
        "object_type": details["object_type"].removeprefix("ET_"),
        "entry": details["entry_point"]["value"],
        "program_count": programs["count"],
        "program_offset": int(programs["offset"]["value"], 16),
        "program_entry_size": programs["entry_size"],
        "section_count": sections["count"],
        "section_offset": int(sections["offset"]["value"], 16),
        "section_entry_size": sections["entry_size"],
        "section_name_index": sections["name_index"],
        "header_size": details["header_size"],
        "version": details["version"],
        "identity_version": details["identity_version"],
        "flags": details["header_flags"],
    }
    for field, value in reference.items():
        compare(fixture, field, observed[field], value)
    return reference


def compare_loads(fixture, document, details, output):
    rows = []
    for line in output.splitlines():
        if not line.startswith("  LOAD "):
            continue
        _, offset, va, pa, file_size, mem_size, *flags, alignment = line.split()
        rows.append({
            "offset": hex(int(offset, 16)), "va": hex(int(va, 16)), "pa": hex(int(pa, 16)),
            "filesz": int(file_size, 16), "memsz": int(mem_size, 16),
            "permissions": [label for flag, label in (("R", "read"), ("W", "write"), ("E", "execute"))
                            if flag in "".join(flags)],
            "align": int(alignment, 16),
        })
    observed = [s for core, s in zip(document["segments"], details["segments"], strict=True)
                if core["kind"] == "PT_LOAD"]
    compare(fixture, "PT_LOAD count", len(observed), len(rows))
    if not rows:
        raise ValueError(f"{fixture}: no PT_LOAD reference rows")
    for index, (load, row) in enumerate(zip(observed, rows, strict=True)):
        checks = {
            "offset": load["file_offset"]["value"], "va": load["link_va"]["value"],
            "pa": load["declared_physical_address"], "filesz": load["file_size"],
            "memsz": load["memory_size"], "permissions": load["permissions"], "align": load["alignment"],
        }
        for field, value in row.items():
            compare(fixture, f"LOAD {index} {field}", checks[field], value)
    return rows


def compare_sections(fixture, document, details, output):
    rows = []
    for index, columns in re.findall(r"^\s*\[\s*(\d+)\]\s+(.*)$", output, re.MULTILINE):
        fields = columns.split()
        name = fields.pop(0) if index != "0" else None
        kind, va, offset, size, entsize, *flags, link, info, align = fields
        rows.append({
            "index": int(index), "name": name,
            "kind": "SHT_" + ("GNU_" + kind if kind in {"VERSYM", "VERNEED", "VERDEF"} else kind),
            "va": hex(int(va, 16)) if "A" in "".join(flags) else None,
            "offset": hex(int(offset, 16)), "size": int(size, 16),
            "entry_size": int(entsize, 16), "link": int(link), "info": int(info), "align": int(align),
        })
    compare(fixture, "section rows", len(details["sections"]), len(rows))
    for core, section, row in zip(document["sections"], details["sections"], rows, strict=True):
        checks = {
            "index": section["index"], "name": core["name"], "kind": section["kind"],
            "va": section["declared_va"]["value"] if section["declared_va"] else None,
            "offset": section["file_offset"]["value"], "size": section["size_bytes"],
            "entry_size": section["entry_size"], "link": section["link"],
            "info": section["info"], "align": section["alignment"],
        }
        for field, value in row.items():
            compare(fixture, f"section {row['index']} {field}", checks[field], value)
        if row["kind"] == "SHT_NOBITS":
            compare(fixture, f"section {row['index']} file span", core["file_span"], None)
    return rows


def verify(fixture, config):
    evidence = ingest_fixture(fixture, repository=ROOT, config=config)
    compare(fixture, "effective config hash", evidence.config_sha256, config_sha256(config))
    with open_verified_snapshot(evidence, repository=ROOT, config=config) as fd:
        original = os.fstat(fd)
        document = analyze_snapshot(evidence, repository=ROOT, config=config)
        compare(fixture, "report run ID", document["run_id"], evidence.run_id)
        compare(fixture, "report digest", document["binary_id"], evidence.binary_id)
        compare(fixture, "report configuration", document["config_sha256"], evidence.config_sha256)
        compare(fixture, "report input", document["input"],
                {"fixture_id": fixture, "size_bytes": evidence.size_bytes})
        results = [run(command, fd) for command in COMMANDS]
        with open_verified_snapshot(evidence, repository=ROOT, config=config) as checked:
            compare(fixture, "snapshot inode identity", os.path.samestat(original, os.fstat(checked)), True)
    (header, segments, sections, dynamic, symbols) = (result[0] for result in results)
    details = document["extensions"]["binarylab.elf"]
    readelf_header = compare_headers(fixture, details, header)
    loads = compare_loads(fixture, document, details, segments)
    readelf_sections = compare_sections(fixture, document, details, sections)
    pie = bool(re.search(r"\(FLAGS_1\).*\bPIE\b", dynamic))
    compare(fixture, "DF_1_PIE", details["image_kind"] == "pie", pie)
    observed_symbols = {
        name: {"address": hex(int(address, 16)), "type": kind}
        for address, kind, name in re.findall(r"^([\da-f]+)\s+(\S)\s+(\S+)$", symbols, re.MULTILINE)
        if name in SYMBOLS
    }
    for command, (_, stderr, _) in zip(COMMANDS, results, strict=True):
        if stderr and not (command[0] == "nm" and stderr.strip().endswith(": no symbols")):
            raise ValueError(f"{fixture}: unexpected diagnostic from {command[0]}")
    return {
        "fixture": fixture, "binary_id": evidence.binary_id, "config_sha256": evidence.config_sha256,
        "run_id": evidence.run_id, "size_bytes": evidence.size_bytes, "snapshot_reverified": True,
        "commands": [
            {"args": [*command, "<verified-snapshot-fd>"], "exit": result[2]}
            for command, result in zip(COMMANDS, results, strict=True)
        ],
        "matched_header": readelf_header, "matched_loads": loads, "matched_sections": readelf_sections,
        "matched_entry_file_offset": entry_file_offset(fixture, details, readelf_header, loads),
        "readelf_dynamic": {"pie": pie, "needed": re.findall(r"\(NEEDED\).*\[([^\]]+)\]", dynamic)},
        "nm_source_symbol_matches": observed_symbols,
        "nm_reports_no_symbols": results[-1][1].strip().endswith(": no symbols"),
    }


def entry_file_offset(fixture, details, header, loads):
    entry = int(header["entry"], 16)
    offsets = [hex(int(row["offset"], 16) + entry - int(row["va"], 16)) for row in loads
               if int(row["va"], 16) <= entry < int(row["va"], 16) + row["filesz"]]
    if len(offsets) != 1:
        raise ValueError(f"{fixture}: expected one entry file offset from readelf LOAD rows")
    compare(fixture, "entry file offset", details["entry_file_offset"]["value"], offsets[0])
    return offsets[0]


def main():
    config = load_config(ROOT / "configs/default.toml")
    programs = {tool: run((tool, "--version"))[0].splitlines()[0] for tool in ("readelf", "nm")}
    records = [verify(fixture, config) for fixture in FIXTURES]
    print(json.dumps({"tools": programs, "comparisons": records}, indent=2))


if __name__ == "__main__":
    main()
