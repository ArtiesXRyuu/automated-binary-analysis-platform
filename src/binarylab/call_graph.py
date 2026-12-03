"""Verified static call sites and selected references for manifest-approved snapshots."""

import hashlib
import json
import re
from collections import Counter
from html import escape
from pathlib import Path

import networkx as nx

from . import cfg
from .adapters import elf_layout, pe_layout
from .adapters._span import UINT64_MAX, address, fits
from .adapters.cfg_evidence import _FLOW_TYPES, _location, read_export
from .adapters.ghidra_evidence import _address, _keys, _mappings, _space, _text, _verify
from .adapters.ghidra_process import GhidraToolchain
from .evidence import IngestionEvidence
from .ghidra import _analyze_snapshot

PROVENANCE = {"engine": "ghidra", "stage": "call-references", "confidence": "observed"}
_JUMPS = _FLOW_TYPES["branch"] | _FLOW_TYPES["indirect"]
_CALLS = _FLOW_TYPES["call"]
_DATA_TYPES = {"DATA", "PARAM", "DATA_IND", "READ", "WRITE", "READ_WRITE", "READ_IND", "WRITE_IND",
               "READ_WRITE_IND", "THUNK", "EXTERNAL"}
_READ_TYPES = {"READ", "READ_IND", "READ_WRITE", "READ_WRITE_IND"}
_WRITE_TYPES = {"WRITE", "WRITE_IND", "READ_WRITE", "READ_WRITE_IND"}
_PREFIXES = frozenset(range(0x40, 0x50)) | {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF2, 0xF3}


def analyze_snapshot(evidence: IngestionEvidence, *, repository: Path, config: dict,
                     toolchain: GhidraToolchain) -> dict:
    """Run the fixed exporter once and validate references alongside the earlier evidence."""
    cfg._require_networkx()
    return _analyze_snapshot(evidence, repository=repository, config=config, toolchain=toolchain, xrefs=True)


def _identity(kind: str, binary_id: str, *keys) -> str:
    encoded = json.dumps((binary_id, *keys), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return f"{kind}-{hashlib.sha256(encoded).hexdigest()}"


def _partition(rows: list, footer: dict) -> tuple[list, list]:
    cfg_rows, refs = [], []
    owner = block = None
    prior_site, prior_end, inspected = -1, 0, 0
    prior_instruction = None
    call_reference_present = None
    for row in rows:
        _verify(isinstance(row, dict))
        kind = row.get("kind")
        if kind == "block":
            _keys(row, "kind function entry entries ranges")
            owner, block = _location(row["function"]), _location(row["entry"])
            prior_site, prior_end = -1, 0
        if kind != "reference":
            cfg_rows.append(row)
            continue
        _keys(row, "kind block site size bytes flow mnemonic category type target operand read write library symbol")
        _verify(block is not None and _location(row["block"]) == block)
        site, size = _location(row["site"]), row["size"]
        _verify(site >= prior_site and fits(site, size, UINT64_MAX) and 1 <= size <= 15)
        instruction = (size, row["bytes"], row["flow"], row["mnemonic"])
        if site != prior_site:
            _verify(site >= prior_end)
            inspected += 1
            prior_end = site + size
            call_reference_present = None
        else:
            _verify(instruction == prior_instruction)
        if row["category"] == "call":
            present = row["target"] is not None
            _verify(call_reference_present is None or call_reference_present == present)
            call_reference_present = present
        prior_site, prior_instruction = site, instruction
        refs.append((owner, block, row))
    _verify(len(refs) == footer["references"] and inspected <= footer["cfg_instructions"])
    return cfg_rows, refs


def _validate_reference(row: dict) -> None:
    kind, ref_type, target, operand = (row[key] for key in ("category", "type", "target", "operand"))
    _verify(isinstance(kind, str) and kind in {"call", "jump", "data", "unknown"}
            and _text(row["flow"], 64) and _text(row["mnemonic"], 48)
            and type(row["read"]) is bool and type(row["write"]) is bool)
    for key in ("symbol", "library"):
        _verify(row[key] is None or _text(row[key], 768))
    if target is None:
        _verify(kind == "call" and ref_type is None and operand is None and not (row["read"] or row["write"])
                and row["library"] is None and row["symbol"] is None)
    else:
        _keys(target, "space value")
        _verify(_space(target["space"]) and _text(ref_type, 64) and type(operand) is int and -2 <= operand <= 32)
        _address(target["value"])
        _verify(target["space"] == "EXTERNAL" or row["symbol"] is None and row["library"] is None)
        _verify(row["read"] == (ref_type in _READ_TYPES) and row["write"] == (ref_type in _WRITE_TYPES))
    instruction_call = row["mnemonic"] == "call" and row["flow"] in _CALLS
    instruction_jump = row["flow"] in _JUMPS or row["mnemonic"] in {"jmp", "jmpf"}
    if kind == "call":
        _verify(instruction_call
                and (ref_type is None or ref_type in _CALLS) and not (row["read"] or row["write"]))
    elif kind == "jump":
        _verify(ref_type in _JUMPS or ref_type in _CALLS and instruction_jump)
    elif kind == "data":
        _verify(ref_type in _DATA_TYPES)
    else:
        _verify(ref_type not in _JUMPS | _DATA_TYPES
                and not (ref_type in _CALLS and (instruction_jump or instruction_call)))


def _within(ranges: list, start: int, size: int) -> dict | None:
    for region in ranges:
        raw = int(region["program_start"]["value"], 16)
        if fits(start - raw, size, region["size_bytes"]):
            return region
    return None


def _target(raw, mappings: list, translate, delta: int, space: str) -> tuple:
    if raw is None:
        return "unresolved", None, None
    if raw["space"] == "EXTERNAL":
        return "external", None, None
    if raw["space"] != "ram":
        return "unsupported_address_space", None, None
    value = int(raw["value"], 16)
    normalized = value - delta
    for mapping in mappings:
        if mapping.offset is None or not fits(value - mapping.start, 1, mapping.size):
            continue
        try:
            offset = translate(normalized, 1)
        except (elf_layout.ElfError, pe_layout.PeError):
            break
        if offset == mapping.offset + value - mapping.start:
            return "mapped", address(space, normalized), address("file_offset", offset)
        break
    return "unmapped_or_virtual", None, None


def _verify_indirect_encoding(code: bytes) -> None:
    mode, group, rm = code[1] >> 6, code[1] >> 3 & 7, code[1] & 7
    if mode == 3:
        _verify(group == 2 and len(code) == 2)
        return
    length = 2
    if rm == 4:
        _verify(len(code) >= 3)
        rm = code[2] & 7
        length += 1
    displacement = (4 if rm == 5 else 0) if mode == 0 else (1 if mode == 1 else 4)
    _verify(len(code) == length + displacement)


def _call_resolution(payload, site, row, target, target_status, entries, delta):
    # Check the x86-64 CALL opcode at the verified Ghidra instruction boundary.
    # Only E8 rel32 can establish a direct internal callee.
    opcode = next((index for index, byte in enumerate(payload) if byte not in _PREFIXES), len(payload))
    code = payload[opcode:]
    if len(code) >= 2 and code[0] == 0xFF and (code[1] >> 3 & 7) in {2, 3}:
        _verify_indirect_encoding(code)
        return "indirect", "external" if target_status == "external" else "unresolved", None
    _verify(len(code) == 5 and code[0] == 0xE8)
    observed = row["target"]
    if observed is not None and observed["space"] == "ram":
        immediate = (site + len(payload) + int.from_bytes(code[1:], "little", signed=True)) & UINT64_MAX
        _verify(immediate == int(observed["value"], 16) - delta)
    if target_status == "external":
        return "direct", "external", None
    callee = entries.get(target["value"]) if target is not None else None
    return "direct", "internal" if callee is not None else "unresolved", callee


def _metrics(nodes: list, calls: list, xrefs: list) -> dict:
    ids = set(nodes)
    _verify(len(ids) == len(nodes))
    pairs = set()
    for item in calls:
        caller, callee = item["caller_id"], item["callee_id"]
        _verify(caller in ids)
        if item["resolution"] == "internal":
            _verify(callee in ids)
            pairs.add((caller, callee))
        else:
            _verify(callee is None and item["resolution"] in {"external", "unresolved"})
    graph = nx.DiGraph()
    graph.add_nodes_from(sorted(ids))
    graph.add_edges_from(sorted(pairs))
    resolutions = Counter(item["resolution"] for item in calls)
    return {
        "internal_functions": graph.number_of_nodes(), "observed_calls": len(calls),
        "unique_call_sites": len({item["site_id"] for item in calls}),
        "resolved_internal_calls": resolutions["internal"], "external_calls": resolutions["external"],
        "unresolved_calls": resolutions["unresolved"], "unique_internal_pairs": graph.number_of_edges(),
        "recursion_self_edges": nx.number_of_selfloops(graph),
        "indirect_calls": sum(item["kind"] == "indirect" for item in calls),
        "xrefs_by_category": dict(sorted(Counter(item["kind"] for item in xrefs).items())),
    }


def _references(refs, functions, ghidra, graphs, mappings, data, format_name, binary_id, limits):
    layout = (elf_layout.preflight if format_name == "ELF64" else pe_layout.preflight)(
        data, file_limit=limits["file_bytes"], section_limit=limits["sections"])
    translate = layout.mapping.file_offset if format_name == "ELF64" else layout.address_map.file_offset
    space = "elf_link_va" if format_name == "ELF64" else "pe_rva"
    delta = ghidra["program_to_normalized_delta"]
    entries = {item["entry"]["value"]: item["id"] for item in functions}
    _verify(len(entries) == len(functions))
    function_details = {row["id"]: row for row in ghidra["function_details"]}
    blocks = {(int(function_details[graph["function_id"]]["program_entry"]["value"], 16),
               int(block["program_entry"]["value"], 16)): block
              for graph in graphs for block in graph["blocks"]}
    observed, calls, xrefs = set(), [], []
    omitted = 0
    for owner, entry, row in refs:
        _validate_reference(row)
        block = blocks.get((owner, entry))
        site, size = _location(row["site"]), row["size"]
        _verify(block is not None and isinstance(row["bytes"], str) and re.fullmatch(r"[0-9a-f]{2,30}", row["bytes"])
                and len(row["bytes"]) == 2 * size)
        region = _within(block["ranges"], site, size)
        _verify(region is not None)
        caller = block["function_id"]
        body = function_details[caller]["ranges"] or []
        _verify(any(fits(site - int(part["program_start"], 16), size, part["size_bytes"]) for part in body))
        if not block["verified"]:
            omitted += 1
            continue
        offset = int(region["file_offset"]["value"], 16) + site - int(region["program_start"]["value"], 16)
        normalized = site - delta
        payload = bytes.fromhex(row["bytes"])
        _verify(fits(offset, size, len(data)) and payload == data[offset:offset + size])
        raw = row["target"]
        status, target, target_offset = _target(raw, mappings, translate, delta, space)
        site_id = _identity("site", binary_id, caller, row["site"])
        ref_id = _identity("xref", binary_id, site_id, row)
        if ref_id in observed:
            continue
        observed.add(ref_id)
        category = row["category"]
        source = address(space, normalized)
        context = {
            "site_id": site_id, "function_id": caller, "program_site": row["site"], "program_reference": raw,
            "site_file_offset": address("file_offset", offset), "reference_file_offset": target_offset,
            "mapped_reference": target, "flow_type": row["flow"], "reference_type": row["type"],
            "instruction_size_bytes": size, "mnemonic": row["mnemonic"], "reference_resolution": status,
            "operand": row["operand"], "read": row["read"], "write": row["write"],
            "library": row["library"], "symbol": row["symbol"], "engine_version": ghidra["engine_version"],
            "resolution": status,
        }
        if category == "call":
            kind, resolution, callee = _call_resolution(payload, normalized, row, target, status, entries, delta)
            if resolution != "internal":
                target = None
            item = {"id": _identity("call", binary_id, ref_id), "caller_id": caller, "site": source,
                    "callee_id": callee, "target": target, "kind": kind, "provenance": PROVENANCE.copy()}
            calls.append(item | context | {"resolution": resolution, "xref_id": ref_id,
                                           "callee_thunk": function_details[callee]["thunk"] if callee else None})
            context["resolution"] = resolution
        xrefs.append({"id": ref_id, "source": source, "target": target, "kind": category,
                      "provenance": PROVENANCE.copy()} | context)
    order = lambda row: (int(row["program_site"]["value"], 16), row["function_id"], row["id"])
    return sorted(calls, key=order), sorted(xrefs, key=order), omitted


def _core(rows, keys):
    return [{key: row[key] for key in keys.split()} for row in rows]


def _normalize(raw: bytes, data: bytes, evidence, document: dict, limits: dict) -> tuple:
    selected = len(document["extensions"]["binarylab.disassembly"]["ranges"])
    prior, rows, footer, effective = read_export(raw, limits, selected, xrefs=True)
    cfg_rows, refs = _partition(rows, footer)
    functions, ghidra, core_cfg, details = cfg._normalize_rows(
        prior, cfg_rows, footer, effective, data, evidence, document, limits)
    header = prior[0]
    mappings = _mappings(header, evidence.declared_format, evidence.binary_id[7:], len(data))
    calls, xrefs, omitted = _references(
        refs, functions, ghidra, details["graphs"], mappings, data, evidence.declared_format, evidence.binary_id, limits)
    nodes = [
        {"id": item["id"], "binary_scoped_id": _identity(
            "function", evidence.binary_id, item["program_entry"]),
         "program_entry": item["program_entry"], "name": item["name"], "thunk": item["thunk"],
         "category": {"external": "external", "mapping_unresolved": "unresolved",
                      "analysis_candidate": "internal"}[item["interpretation"]]}
        for item in ghidra["function_details"]
    ]
    metrics = _metrics([row["id"] for row in functions], calls, xrefs)
    document["cfgs"] = core_cfg
    document["calls"] = _core(calls, "id caller_id site callee_id target kind provenance")
    document["xrefs"] = _core(xrefs, "id source target kind provenance")
    document["extensions"]["binarylab.cfg"] = details | {"export_version": 3}
    document["extensions"]["binarylab.call_graph"] = {
        "version": 1, "export_version": 3, "networkx_version": cfg.NETWORKX_VERSION,
        "engine_version": ghidra["engine_version"], "source_binary_id": evidence.binary_id,
        "coverage": "PARTIAL", "nodes": nodes, "calls": calls, "xrefs": xrefs, "metrics": metrics,
        "effective_limits": effective, "cfg_edge_records": footer["edges"],
        "reference_records": footer["references"], "comparison_instructions": footer["instructions"],
        "listing_instructions": footer["cfg_instructions"], "unverified_source_records": omitted,
        "duplicate_reference_records": len(refs) - omitted - len(xrefs),
        "budget_limited": footer["cfg_limited"] or footer["references_limited"] or footer["limited"],
        "coverage_limits": {"cfg": footer["cfg_limited"], "references": footer["references_limited"],
                            "functions_or_comparison": footer["limited"]},
    }
    document["limitations"].extend([
        {"code": "CFG_STATIC_OBSERVATIONS", "stage": "cfg", "scope": "run"},
        {"code": "CALL_GRAPH_SELECTED_STATIC_REFERENCES", "stage": "call-references", "scope": "run"},
    ])
    return functions, ghidra


def render_graph(evidence: dict, *, max_nodes: int = cfg.DISPLAY_NODES) -> dict:
    """Return bounded display data independently of evidence publication."""
    if type(max_nodes) is not int or not 0 <= max_nodes <= cfg.DISPLAY_NODES:
        raise ValueError("max_nodes must be between 0 and 200")
    result = {"metrics": dict(evidence["metrics"])}
    if len(evidence["nodes"]) > max_nodes:
        return result | {"display": "summary"}
    nodes = [{"id": node["id"], "category": node["category"],
              "label": escape(node["name"] or node["program_entry"]["value"])} for node in evidence["nodes"]]
    links = Counter((item["caller_id"], item["callee_id"])
                    for item in evidence["calls"] if item["resolution"] == "internal")
    return result | {"display": "graph", "nodes": nodes,
                     "edges": [{"source": left, "target": right, "observations": count}
                               for (left, right), count in sorted(links.items())]}
