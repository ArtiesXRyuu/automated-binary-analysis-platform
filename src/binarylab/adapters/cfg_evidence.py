"""Validate bounded Ghidra block and flow observations before graph construction."""

from collections import defaultdict
from itertools import pairwise

from ._span import UINT64_MAX, address, fits, span
from .ghidra_evidence import (
    _address,
    _decode_export,
    _function_rows,
    _keys,
    _text,
    _verify,
)
from .ghidra_process import MAX_FUNCTIONS

PROVENANCE = {"engine": "ghidra", "stage": "cfg", "confidence": "inferred"}
CORE_KINDS = {"branch", "fallthrough", "indirect", "unknown"}
# Ghidra 12.2 RefType names and the observations the reviewed script can emit.
_BRANCH_TYPES = {"UNCONDITIONAL_JUMP", "CONDITIONAL_JUMP", "JUMP_TERMINATOR",
                 "JUMP_OVERRIDE_UNCONDITIONAL", "CALLOTHER_OVERRIDE_JUMP"}
TERMINATING_CALL_TYPES = {"CALL_TERMINATOR", "COMPUTED_CALL_TERMINATOR", "CONDITIONAL_CALL_TERMINATOR"}
_FLOW_TYPES = {
    "branch": _BRANCH_TYPES,
    "fallthrough": {"FALL_THROUGH"},
    "indirect": {"COMPUTED_JUMP", "CONDITIONAL_COMPUTED_JUMP"},
    "call": TERMINATING_CALL_TYPES | {"UNCONDITIONAL_CALL", "CONDITIONAL_CALL", "COMPUTED_CALL",
                                      "CONDITIONAL_COMPUTED_CALL", "CALL_OVERRIDE_UNCONDITIONAL",
                                      "CALLOTHER_OVERRIDE_CALL"},
    "return": {"TERMINATOR"},
    "terminal": {"TERMINATOR", "CONDITIONAL_TERMINATOR"},
    "exceptional": {"TERMINATOR", "CONDITIONAL_TERMINATOR"},
    "unknown": {"INVALID", "FLOW", "INDIRECTION"},
}
_MAX_RANGES = 128


def read_export(raw: bytes, limits: dict, selected_ranges: int, *, xrefs: bool = False) -> tuple:
    function_limit = min(limits["functions"], MAX_FUNCTIONS)
    instruction_limit = min(limits["instructions"], 100000)
    selected_limit = min(instruction_limit, selected_ranges * 256)
    block_limit, edge_limit = min(limits["blocks"], 20000), min(limits["edges"], 50000)
    rows = _decode_export(raw, function_limit + selected_limit + block_limit + edge_limit)
    header, footer = rows[0], rows[-1]
    _verify(type(header.get("version")) is int and header["version"] == (3 if xrefs else 2))
    footer_keys = "kind functions instructions limited blocks edges cfg_instructions cfg_limited"
    _keys(footer, footer_keys + (" references references_limited" if xrefs else ""))
    _verify(fits(footer["functions"], 0, function_limit) and fits(footer["instructions"], 0, selected_limit)
            and fits(footer["blocks"], 0, block_limit) and fits(footer["edges"], 0, edge_limit)
            and fits(footer["cfg_instructions"], footer["instructions"], instruction_limit)
            and type(footer["cfg_limited"]) is bool)
    reference_count = footer.get("references", 0)
    _verify(fits(reference_count, footer["edges"], edge_limit)
            and (not xrefs or type(footer["references_limited"]) is bool
                 and (not footer["references_limited"] or reference_count + footer["edges"] == edge_limit)))
    split = 1 + footer["functions"] + footer["instructions"]
    _verify(len(rows) == split + footer["blocks"] + footer["edges"] + reference_count + 1)
    v1_footer = {k: footer[k] for k in ("kind", "functions", "instructions", "limited")}
    function_rows = _function_rows([header | {"version": 1}, *rows[1:split], v1_footer],
                                   function_limit, selected_limit)
    return function_rows, rows[split:-1], footer, {
        "functions": function_limit, "blocks": block_limit, "edges": edge_limit,
        "instructions": instruction_limit,
    }


def _location(value: dict, *, destination: bool = False) -> int:
    _keys(value, "space value")
    _verify(value["space"] == "ram" or destination and value["space"] in ("EXTERNAL", "NO_ADDRESS"))
    return _address(value["value"])


def _contains(intervals: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(low <= start < end <= high for low, high in intervals)


def _merged(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    result = []
    for start, end in sorted(intervals):
        if result and result[-1][1] == start:
            result[-1] = (result[-1][0], end)
        else:
            result.append((start, end))
    return result


def _block(row: dict, function: dict, owner: dict, delta: int, mappings: list) -> dict:
    entry = _location(row["entry"])
    _verify(isinstance(row["entries"], list) and 1 <= len(row["entries"]) <= _MAX_RANGES
            and isinstance(row["ranges"], list) and 1 <= len(row["ranges"]) <= _MAX_RANGES)
    starts = sorted(_location(item) for item in row["entries"])
    _verify(len(starts) == len(set(starts)) and starts[0] == entry)
    raw_ranges, ranges = [], []
    member = backed = True
    space = function["entry"]["space"] if function else None
    for item in row["ranges"]:
        _keys(item, "space start size")
        start, size = _location({"space": item["space"], "value": item["start"]}), item["size"]
        _verify(fits(start, size, UINT64_MAX) and size > 0
                and (not raw_ranges or raw_ranges[-1][1] <= start))
        end = start + size
        raw_ranges.append((start, end))
        in_body = _contains(owner["body"], start, end)
        matching = [item for low, high, item in mappings if low <= start < end <= high]
        verified = function is not None and in_body and len(matching) == 1 and fits(start - delta, size, UINT64_MAX)
        member &= in_body
        backed &= verified
        ranges.append({"program_start": address("ram", start), "size_bytes": size,
                       "normalized_span": span(space, start - delta, size) if verified else None,
                       "file_offset": address("file_offset", int(matching[0]["file_offset"]["value"], 16)
                                              + start - int(matching[0]["program_start"], 16)) if verified else None})
    _verify(all(_contains(raw_ranges, start, start + 1) for start in starts)
            and any(start < high and low < end for start, end in raw_ranges for low, high in owner["body"]))
    return {
        "id": f'{owner["id"]}-block-{entry:x}', "function_id": owner["id"], "program_entry": row["entry"],
        "entry": address(space, entry - delta) if backed else None,
        "program_entries": [address("ram", start) for start in starts], "ranges": ranges,
        "body_member": member, "verified": backed, "provenance": PROVENANCE.copy(),
    }


def _edge(row: dict, block: dict) -> dict:
    _keys(row, "kind block site target reference flow flow_type")
    _verify(_location(row["block"]) == _location(block["program_entry"]))
    site = _location(row["site"])
    _verify(any(int(item["program_start"]["value"], 16) <= site
                < int(item["program_start"]["value"], 16) + item["size_bytes"] for item in block["ranges"]))
    flow, flow_type = row["flow"], row["flow_type"]
    _verify(isinstance(flow, str) and flow in _FLOW_TYPES and _text(flow_type, 64))
    for key in ("target", "reference"):
        if row[key] is not None:
            _location(row[key], destination=True)
    _verify(flow not in {"return", "exceptional"} or row["target"] is None and row["reference"] is None)
    _verify((row["target"] is None) == (row["reference"] is None))
    missing_transfer = flow == "unknown" and row["target"] is None and flow_type in _BRANCH_TYPES | {"FALL_THROUGH"}
    _verify(flow_type in _FLOW_TYPES[flow] or missing_transfer)
    _verify(flow not in {"branch", "fallthrough"} or row["target"] is not None)
    return {"source_block_id": block["id"], "program_site": row["site"],
            "program_target": row["target"], "program_reference": row["reference"],
            "kind": flow, "flow_type": row["flow_type"], "provenance": PROVENANCE.copy()}


def _address_key(value):
    return ("", -1) if value is None else (value["space"], int(value["value"], 16))


def _edge_key(edge):
    return (edge["source_block_id"], _address_key(edge["program_site"]), edge["kind"],
            _address_key(edge["program_target"]), _address_key(edge["program_reference"]), edge["flow_type"])


def _resolve(edge: dict, blocks: dict, by_id: dict, owner: dict, delta: int, space: str) -> dict:
    source = by_id[edge["source_block_id"]]
    raw_target, raw_ref = edge["program_target"], edge["program_reference"]
    kind = edge["kind"]
    target = blocks.get(int(raw_target["value"], 16)) if raw_target and raw_target["space"] == "ram" else None
    scope = "none"
    if raw_target is not None:
        if "EXTERNAL" in (raw_target["space"], raw_ref["space"]):
            scope = "external"
        elif raw_target["space"] != "ram" or raw_ref["space"] != "ram":
            scope = "unsupported_destination"
        else:
            ref = int(raw_ref["value"], 16)
            referenced_block = blocks.get(ref)
            _verify(kind not in CORE_KINDS - {"unknown"} or target is None or referenced_block is None
                    or target is referenced_block)
            scope = "function_body" if _contains(owner["body"], ref, ref + 1) else "outside_function_body"
    classification, target_id = kind, None
    if kind in {"call", "return", "terminal", "exceptional"}:
        pass
    elif scope == "external":
        classification = "external"
    elif scope == "unsupported_destination":
        classification = "unsupported_destination"
    elif kind == "unknown" or raw_ref is None:
        classification = "unresolved"
    elif scope == "outside_function_body":
        classification = "interprocedural"
    elif source["verified"] and target and target["verified"] and raw_ref in target["program_entries"]:
        classification, target_id = "internal", target["id"]
    else:
        classification = "unresolved"
    return edge | {"classification": classification, "target_scope": scope, "target_block_id": target_id,
                   "evidence_address": address(space, int(edge["program_site"]["value"], 16) - delta)
                   if source["verified"] else None}


def observations(rows: list, footer: dict, functions: list, ghidra: dict) -> tuple[dict, int]:
    owners = {}
    for item in ghidra["function_details"]:
        if item["external"]:
            continue
        body = []
        for part in item["ranges"] or []:
            start = int(part["program_start"], 16)
            body.append((start, start + part["size_bytes"]))
        owners[int(item["program_entry"]["value"], 16)] = {"id": item["id"], "body": _merged(body)}
    normalized = {item["id"]: item for item in functions}
    delta = ghidra["program_to_normalized_delta"]
    mappings = [(int(item["program_start"], 16),
                 int(item["program_start"], 16) + item["normalized_span"]["size_bytes"], item)
                for item in ghidra["executable_file_mappings"]]
    blocks, edges = defaultdict(dict), defaultdict(dict)
    function_entry = current = None
    block_count = edge_count = 0
    for row in rows:
        _verify(isinstance(row, dict))
        if row.get("kind") == "block":
            _keys(row, "kind function entry entries ranges")
            function_entry = _location(row["function"])
            _verify(function_entry in owners)
            owner = owners[function_entry]
            current = _block(row, normalized.get(owner["id"]), owner, delta, mappings)
            entry = _location(current["program_entry"])
            _verify(entry not in blocks[function_entry])
            blocks[function_entry][entry] = current
            block_count += 1
        else:
            _verify(row.get("kind") == "edge" and current is not None)
            observation = _edge(row, current)
            edges[function_entry][_edge_key(observation)] = observation
            edge_count += 1
    _verify(block_count == footer["blocks"] and edge_count == footer["edges"])
    result = {}
    for entry, owner in sorted(owners.items()):
        by_entry = blocks[entry]
        by_id = {item["id"]: item for item in by_entry.values()}
        ordered = [by_entry[key] for key in sorted(by_entry)]
        starts = {}
        for item in ordered:
            for loc in item["program_entries"]:
                start = int(loc["value"], 16)
                _verify(start not in starts)
                starts[start] = item
        intervals = sorted((int(part["program_start"]["value"], 16),
                            int(part["program_start"]["value"], 16) + part["size_bytes"])
                           for block in ordered for part in block["ranges"])
        _verify(all(left[1] <= right[0] for left, right in pairwise(intervals)))
        function = normalized.get(owner["id"])
        space = function["entry"]["space"] if function else None
        result[owner["id"]] = {
            "blocks": ordered, "edges": [_resolve(edges[entry][key], starts, by_id, owner, delta, space)
                                         for key in sorted(edges[entry])],
            "body_covered": bool(intervals) and _merged(intervals) == owner["body"],
            "entry_id": starts[entry]["id"] if entry in starts else None,
        }
    return result, edge_count - sum(len(item["edges"]) for item in result.values())
