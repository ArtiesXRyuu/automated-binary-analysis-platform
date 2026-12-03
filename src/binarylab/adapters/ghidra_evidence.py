"""Validate the reviewed Ghidra export against independent executable layout evidence."""

import json
import re
from dataclasses import dataclass
from itertools import pairwise

from ..manifest import _invalid_constant, _unique_keys
from . import elf_layout, pe_layout
from ._span import UINT64_MAX, address, fits, span
from .ghidra_process import (
    GHIDRA_VERSION,
    HEAP_MIB,
    JAVA_RUNTIME,
    MAX_EXPORT_BYTES,
    MAX_EXPORT_RECORD_BYTES,
    MAX_FUNCTIONS,
    GhidraError,
)

_PROVENANCE = {"engine": "ghidra", "stage": "function-export", "confidence": "inferred"}
_SOURCES = {"ANALYSIS", "DEFAULT", "IMPORTED", "USER_DEFINED", "AI"}
_ALIASES = {"retq": "ret", "sal": "shl", "movabs": "mov", "setnz": "setne"}
_LOADERS = {"ELF64": "Executable and Linking Format (ELF)", "PE64": "Portable Executable (PE)"}
_MAX_INSTRUCTIONS = 64 * 256


def _verify(condition: bool) -> None:
    if not condition:
        raise GhidraError("GHIDRA_INVALID_EXPORT")


def _text(value, maximum: int) -> bool:
    return isinstance(value, str) and 0 < len(value) <= maximum and value.isascii() and value.isprintable()


def _space(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", value) is not None


def _address(value) -> int:
    _verify(isinstance(value, str) and re.fullmatch(r"0x(?:0|[1-9a-f][0-9a-f]{0,15})", value) is not None)
    return int(value, 16)


def _keys(row, fields: str) -> None:
    _verify(isinstance(row, dict) and set(row) == set(fields.split()))


@dataclass(frozen=True)
class _Mapping:
    start: int
    size: int
    execute: bool
    offset: int | None


def _decode_export(raw: bytes, record_limit: int) -> list:
    if len(raw) > MAX_EXPORT_BYTES:
        raise GhidraError("GHIDRA_EXPORT_LIMIT")
    if not raw.endswith(b"\n"):
        raise GhidraError("GHIDRA_INCOMPLETE_EXPORT")
    lines = raw.split(b"\n", record_limit + 3)
    _verify(len(lines) <= record_limit + 3 and lines[-1] == b"")
    if any(len(line) > MAX_EXPORT_RECORD_BYTES for line in lines):
        raise GhidraError("GHIDRA_EXPORT_RECORD_LIMIT")
    try:
        rows = [json.loads(line, object_pairs_hook=_unique_keys, parse_constant=_invalid_constant) for line in lines[:-1]]
    except (ValueError, RecursionError):
        raise GhidraError("GHIDRA_INVALID_EXPORT") from None
    if rows == [{"kind": "timeout"}]:
        raise GhidraError("GHIDRA_ANALYSIS_TIMEOUT")
    if not rows or not isinstance(rows[-1], dict) or rows[-1].get("kind") != "done":
        raise GhidraError("GHIDRA_INCOMPLETE_EXPORT")
    _verify(len(rows) >= 2 and isinstance(rows[0], dict))
    return rows


def _read_export(raw: bytes, function_limit: int, instruction_limit: int) -> tuple[dict, list, list, dict]:
    return _function_rows(_decode_export(raw, function_limit + instruction_limit), function_limit, instruction_limit)


def _function_rows(rows: list, function_limit: int, instruction_limit: int) -> tuple[dict, list, list, dict]:
    header, footer = rows[0], rows[-1]
    _keys(footer, "kind functions instructions limited")
    _verify(fits(footer["functions"], 0, function_limit) and fits(footer["instructions"], 0, instruction_limit)
            and type(footer["limited"]) is bool and len(rows) == footer["functions"] + footer["instructions"] + 2)
    split = 1 + footer["functions"]
    functions, instructions = rows[1:split], rows[split:-1]
    for row in functions:
        _keys(row, "kind space entry name ranges body_count external thunk source")
        _verify(row["kind"] == "function" and (row["ranges"] is not None or footer["limited"]))
    for row in instructions:
        _keys(row, "kind range start size mnemonic bytes")
        _verify(row["kind"] == "instruction")
    return header, functions, instructions, footer


def _mappings(header: dict, format_name: str, digest: str, file_size: int) -> list[_Mapping]:
    _keys(header, "kind version engine java sha256 loader language compiler heap_bytes processors"
                  " image_base space mappings")
    _verify(header["kind"] == "header" and type(header["version"]) is int and header["version"] == 1
            and header["engine"] == GHIDRA_VERSION and header["java"] == JAVA_RUNTIME and header["sha256"] == digest
            and header["loader"] == _LOADERS[format_name] and header["language"] == "x86:LE:64:default"
            and _space(header["compiler"]) and header["space"] == "ram"
            and fits(header["heap_bytes"], 0, HEAP_MIB * 1024 * 1024) and header["heap_bytes"] > 0
            and fits(header["processors"], 0, 2) and header["processors"] > 0
            and isinstance(header["mappings"], list) and 0 < len(header["mappings"]) <= 512)
    _address(header["image_base"])
    maps = []
    for row in header["mappings"]:
        _keys(row, "start size execute offset")
        start = _address(row["start"])
        size, execute, offset = (row[k] for k in ("size", "execute", "offset"))
        _verify(fits(start, size, UINT64_MAX) and size > 0 and type(execute) is bool
                and (offset is None or fits(offset, size, file_size)))
        maps.append(_Mapping(start, size, execute, offset))
    maps.sort(key=lambda m: m.start)
    _verify(all(a.start + a.size <= b.start for a, b in pairwise(maps)))
    return maps


def _mapping_delta(layout, format_name: str, mappings: list[_Mapping]) -> int:
    if format_name == "ELF64":
        independent = [(s.offset, s.file_size, s.va) for s in layout.mapping.segments
                       if s.type == elf_layout.PT_LOAD and s.flags & 1]
        translate = layout.mapping.file_offset
    else:
        independent = [(s.raw_offset, min(s.virtual_size, s.raw_size), s.rva)
                       for s in layout.address_map.sections if s.characteristics & 0x20000000]
        translate = layout.address_map.file_offset
    deltas = None
    for mapping in mappings:
        if not mapping.execute or mapping.offset is None:
            continue
        candidates = set()
        for offset, size, va in independent:
            displacement = mapping.offset - offset
            if fits(displacement, mapping.size, size):
                start = va + displacement
                try:
                    if translate(start, mapping.size) == mapping.offset:
                        candidates.add(mapping.start - start)
                except (elf_layout.ElfError, pe_layout.PeError):
                    continue
        deltas = candidates if deltas is None else deltas & candidates
    if deltas is None or len(deltas) != 1:
        raise GhidraError("GHIDRA_UNVERIFIED_ADDRESS_MAPPING")
    return next(iter(deltas))


def _cover(mappings: list[_Mapping], start: int, size: int) -> _Mapping | None:
    return next((m for m in mappings if fits(start - m.start, size, m.size)), None)


def _program_contains(maps: list[_Mapping], start: int, size: int) -> bool:
    end = start + size
    for mapped in maps:
        if mapped.start > start:
            return False
        start = max(start, mapped.start + mapped.size)
        if start >= end:
            return True
    return False


def _functions(rows: list, maps: list[_Mapping], header: dict, space: str, delta: int) -> tuple[list, list, bool]:
    core, details = [], []
    uncertain = False
    seen = set()
    for row in rows:
        entry, raw_space, name = _address(row["entry"]), row["space"], row["name"]
        external, thunk, count = row["external"], row["thunk"], row["body_count"]
        _verify(type(external) is bool and raw_space == ("EXTERNAL" if external else header["space"])
                and (name is None or _text(name, 768))
                and type(thunk) is bool and fits(count, 0, UINT64_MAX) and isinstance(row["source"], str)
                and row["source"] in _SOURCES)
        identity = f"ghidra-{raw_space}-{entry:x}"
        _verify(identity not in seen)
        seen.add(identity)
        spans, evidence = [], []
        resolved = not external and raw_space == header["space"]
        entry_map = _cover(maps, entry, 1) if resolved else None
        _verify(not resolved or entry_map is not None)
        resolved = resolved and entry_map is not None and entry_map.execute and entry_map.offset is not None
        ranges = row["ranges"]
        _verify(ranges is None or isinstance(ranges, list) and len(ranges) <= 128)
        if ranges is not None:
            previous = {}
            total = 0
            for item in ranges:
                _keys(item, "space start size")
                start, size, item_space = _address(item["start"]), item["size"], item["space"]
                _verify(item_space == raw_space and fits(start, size, UINT64_MAX) and size > 0
                        and previous.get(item_space, 0) <= start)
                previous[item_space] = start + size
                total += size
                if not external and item_space == header["space"]:
                    _verify(_program_contains(maps, start, size))
                mapped = _cover(maps, start, size) if not external and item_space == header["space"] else None
                normalized = None
                offset = None
                if mapped and mapped.execute and mapped.offset is not None and fits(start - delta, size, UINT64_MAX):
                    normalized = span(space, start - delta, size)
                    offset = address("file_offset", mapped.offset + start - mapped.start)
                    spans.append(normalized)
                else:
                    resolved = False
                evidence.append({"program_space": item_space, "program_start": item["start"],
                                 "size_bytes": size, "normalized_span": normalized, "file_offset": offset})
            _verify(total == count and (external or not ranges or any(
                item["space"] == raw_space and fits(entry - _address(item["start"]), 1, item["size"]) for item in ranges
            )))
        included = resolved and fits(entry - delta, 1, UINT64_MAX)
        if included:
            core.append({"id": identity, "name": name, "entry": address(space, entry - delta),
                         "ranges": spans if ranges is not None else None,
                         "status": "COMPLETE" if spans else "PARTIAL", "provenance": _PROVENANCE.copy()})
        uncertain |= not external and (not included or not spans)
        details.append({
            "id": identity, "name": name, "program_entry": {"space": raw_space, "value": row["entry"]},
            "normalized_entry": address(space, entry - delta) if included else None,
            "file_offset": address("file_offset", entry_map.offset + entry - entry_map.start) if included else None,
            "ranges": evidence if ranges is not None else None, "body_count": count, "external": external,
            "thunk": thunk, "symbol_source": row["source"],
            "confidence": "inferred" if included else "unknown",
            "interpretation": "external" if external else ("analysis_candidate" if included else "mapping_unresolved"),
        })
    return core, details, uncertain


def _mnemonic(value: str) -> str:
    return _ALIASES.get(value.lower(), value.lower())


def _comparison(rows: list, requested: list, maps: list[_Mapping], delta: int, space: str) -> list:
    groups: list[dict] = [{} for _ in requested]
    previous_end = {}
    for row in rows:
        index = row["range"]
        _verify(fits(index, 1, len(requested)))
        selected = requested[index]
        original = _address(row["start"])
        size = row["size"]
        start = original - delta
        base = _address(selected["requested_start"]["value"])
        _verify(fits(start - base, size, selected["requested_bytes"]) and 0 < size <= 15
                and previous_end.get(index, 0) <= start and len(groups[index]) < 256
                and _text(row["mnemonic"], 64) and isinstance(row["bytes"], str)
                and re.fullmatch(r"[a-f0-9]+", row["bytes"]) is not None and len(row["bytes"]) == size * 2)
        mapped = _cover(maps, original, size)
        _verify(mapped is not None and mapped.execute and mapped.offset is not None
                and mapped.offset + original - mapped.start
                == _address(selected["file_offset"]["value"]) + start - base)
        previous_end[index] = start + size
        groups[index][start] = {
            "program_address": row["start"], "address": address(space, start),
            "size_bytes": size, "mnemonic": _mnemonic(row["mnemonic"]), "original_mnemonic": row["mnemonic"],
            "bytes_hex": row["bytes"],
        }
    result = []
    for selected, entries in zip(requested, groups, strict=True):
        capstone = {_address(r["address"]["value"]): {**r, "mnemonic": _mnemonic(r["mnemonic"])}
                    for r in selected["instructions"]}
        matched, missing, extra, divergent = [], [], [], []
        for addr in sorted(capstone.keys() | entries.keys()):
            left, right = capstone.get(addr), entries.get(addr)
            if left is None:
                extra.append(right)
            elif right is None:
                missing.append(left)
            elif all(left[k] == right[k] for k in ("size_bytes", "mnemonic", "bytes_hex")):
                matched.append(right)
            else:
                divergent.append({"ghidra": right, "capstone": left})
        result.append({"range_id": selected["id"], "matched": matched, "missing": missing,
                       "extra": extra, "divergent": divergent})
    return result


def normalize(raw: bytes, data: bytes, evidence, document: dict, limits: dict) -> tuple[list, dict]:
    requested = document["extensions"]["binarylab.disassembly"]["ranges"]
    header, functions, instructions, footer = _read_export(
        raw, min(limits["functions"], MAX_FUNCTIONS), min(limits["instructions"], _MAX_INSTRUCTIONS, len(requested) * 256),
    )
    return normalize_rows(header, functions, instructions, footer, data, evidence, document, limits)


def normalize_rows(header: dict, functions: list, instructions: list, footer: dict,
                   data: bytes, evidence, document: dict, limits: dict) -> tuple[list, dict]:
    requested = document["extensions"]["binarylab.disassembly"]["ranges"]
    fmt = evidence.declared_format
    maps = _mappings(header, fmt, evidence.binary_id[7:], len(data))
    preflight = elf_layout.preflight if fmt == "ELF64" else pe_layout.preflight
    layout = preflight(data, file_limit=limits["file_bytes"], section_limit=limits["sections"])
    delta = _mapping_delta(layout, fmt, maps)
    space = "elf_link_va" if fmt == "ELF64" else "pe_rva"
    core, details, uncertain = _functions(functions, maps, header, space, delta)
    comparison = _comparison(instructions, requested, maps, delta, space)
    return core, {
        "version": 1, "engine_version": header["engine"], "java_runtime": header["java"],
        "loader": header["loader"], "language": header["language"], "compiler": header["compiler"],
        "java_heap_max_bytes": header["heap_bytes"], "java_available_processors": header["processors"],
        "image_base": {"space": header["space"], "value": header["image_base"]},
        "program_to_normalized_delta": delta, "runtime_address": None, "source_binary_id": evidence.binary_id,
        "executable_file_mappings": [
            {"program_start": hex(m.start), "normalized_span": span(space, m.start - delta, m.size),
             "file_offset": address("file_offset", m.offset)}
            for m in maps if m.execute and m.offset is not None
        ],
        "analysis_status": "COMPLETE", "export_complete": True,
        "coverage": "PARTIAL" if footer["limited"] or uncertain else "OBSERVED",
        "observed_function_count": len(functions), "normalized_function_count": len(core),
        "function_details": details, "capstone_version": document["extensions"]["binarylab.disassembly"]["capstone_version"],
        "comparison_status": "OBSERVED" if comparison else "UNKNOWN", "comparisons": comparison,
    }
