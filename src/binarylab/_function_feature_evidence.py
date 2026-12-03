"""Cross-check the bounded evidence consumed by the function feature exporter."""

import re
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import pairwise
from struct import unpack_from

from . import call_graph, cfg
from .adapters import elf, elf_layout, pe, pe_layout
from .adapters._span import UINT64_MAX, address, fits, span
from .adapters.ghidra_evidence import _address, _keys, _mnemonic, _verify

MNEMONIC = re.compile(r"[a-z0-9][a-z0-9_. ]{0,47}", re.ASCII)
CAPSTONE = {"engine": "capstone", "version": "5.0.9", "definition": "ascii-lowercase-v1"}
CFG = {"engine": "ghidra", "version": "12.2", "definition": "verified-internal-endpoint-pairs-v1"}
CALL = {"engine": "ghidra", "version": "12.2", "definition": "distinct-observed-call-sites-v1"}
BODY = {"engine": "ghidra", "version": "12.2", "definition": "file-backed-observed-body-v1"}
LIMITS = {"functions": 5000, "blocks": 20000, "edges": 50000, "instructions": 100000}
ENGINES = {"binarylab": "1", "lief": "0.17.6", "capstone": "5.0.9", "ghidra": "12.2"}


def items(value, maximum: int) -> list:
    _verify(isinstance(value, list) and len(value) <= maximum)
    return value


def indexed(rows, key, maximum: int) -> dict:
    result = {}
    for row in items(rows, maximum):
        _verify(isinstance(row, dict) and isinstance(row.get(key), str) and row[key] not in result)
        result[row[key]] = row
    return result


def location(value, space: str) -> int:
    _keys(value, "space value")
    _verify(value["space"] == space)
    return _address(value["value"])


def interval(value, space: str) -> tuple[int, int]:
    _keys(value, "start size_bytes")
    start, size = location(value["start"], space), value["size_bytes"]
    _verify(fits(start, size, UINT64_MAX) and size > 0)
    return start, start + size


def merged(regions) -> list:
    result = []
    for start, end in sorted(regions):
        _verify(not result or result[-1][1] <= start)
        if result and result[-1][1] == start:
            result[-1] = (result[-1][0], end)
        else:
            result.append((start, end))
    return result


class Layout:
    def __init__(self, data: bytes, evidence, limits: dict):
        is_elf = evidence.declared_format == "ELF64"
        self.space = "elf_link_va" if is_elf else "pe_rva"
        self.layout = (elf_layout if is_elf else pe_layout).preflight(
            data, file_limit=limits["file_bytes"], section_limit=limits["sections"])
        self.metadata = (elf if is_elf else pe)._normalize(self.layout, evidence)
        address_map = self.layout.mapping if is_elf else self.layout.address_map
        self.translate = address_map.file_offset
        candidates = (
            [(f"elf-segment-{n}", s.va, s.offset, s.file_size, s.flags, bool(s.flags & 1))
             for n, s in enumerate(address_map.segments) if s.type == elf_layout.PT_LOAD]
            if is_elf else
            [(f"pe-section-{n}", s.rva, s.raw_offset, s.mapped_size, s.characteristics,
              bool(s.characteristics & 0x20000000)) for n, s in enumerate(address_map.sections, 1)]
        )
        self.mappings = [
            {"id": name, "file_span": span("file_offset", offset, size),
             "virtual_span": span(self.space, start, size), "flags": flags, "executable": execute}
            for name, start, offset, size, flags, execute in candidates if size
        ]
        self.executable = [
            interval(row["virtual_span"], self.space) for row in self.mappings if row["executable"]
        ]
        self.build_id, self.build_reason = _build_id(data, address_map.segments) if is_elf else (
            None, "BUILD_ID_UNSUPPORTED_FORMAT")

    def executable_offset(self, start: int, size: int) -> int:
        _verify(any(low <= start < start + size <= high for low, high in self.executable))
        return self.translate(start, size)


def _build_id(data: bytes, segments) -> tuple:
    """Read bounded GNU build ID notes from checked ELF program segments."""
    budget, records = 65536, 128
    found = set()
    notes = {(segment.offset, segment.file_size) for segment in segments if segment.type == 4 and segment.file_size}
    for offset, size in sorted(notes):
        if size > budget:
            return None, "BUILD_ID_NOTE_LIMIT"
        budget -= size
        end = offset + size
        while offset < end:
            if records == 0:
                return None, "BUILD_ID_NOTE_LIMIT"
            if end - offset < 12:
                return None, "BUILD_ID_MALFORMED_NOTE"
            records -= 1
            namesz, descsz, kind = unpack_from("<III", data, offset)
            name = offset + 12
            desc = name + ((namesz + 3) & ~3)
            offset = desc + ((descsz + 3) & ~3)
            if offset > end:
                return None, "BUILD_ID_MALFORMED_NOTE"
            if kind == 3 and namesz == 4 and data[name:name + namesz] == b"GNU\x00":
                if not 1 <= descsz <= 64:
                    return None, "BUILD_ID_UNSUPPORTED_NOTE"
                found.add(data[desc:desc + descsz].hex())
    if len(found) == 1:
        return {"kind": "gnu", "value": found.pop()}, None
    return None, "BUILD_ID_AMBIGUOUS" if found else "BUILD_ID_NOT_OBSERVED"


def source_identity(analysis: dict, evidence, layout: Layout, effective: dict) -> tuple:
    binary_id = evidence.binary_id
    _verify(analysis["schema_version"] == "1.0.0" and analysis["status"] == "PARTIAL"
            and analysis["architecture"] == evidence.declared_architecture == "x86_64"
            and analysis["format"] == evidence.declared_format and analysis["binary_id"] == binary_id
            and analysis["config_sha256"] == evidence.config_sha256 and analysis["run_id"] == evidence.run_id
            and analysis["input"] == {"fixture_id": evidence.fixture_id, "size_bytes": evidence.size_bytes}
            and set(analysis["address_spaces"]) == {"file_offset", layout.space})
    engines = indexed(analysis["engines"], "name", 8)
    expected_engines = {key: version for key, version in ENGINES.items() if key != "capstone"}
    if analysis["extensions"]["binarylab.disassembly"]["ranges"] and effective["instructions"]:
        expected_engines["capstone"] = ENGINES["capstone"]
    _verify({key: row["version"] for key, row in engines.items()} == expected_engines)
    for collection in ("sections", "segments"):
        expected = layout.metadata.get(collection, [])
        _verify(indexed(analysis.get(collection, []), "id", 4096) == indexed(expected, "id", 4096))
    extensions = analysis["extensions"]
    for key, value in layout.metadata["extensions"].items():
        _verify(extensions.get(key) == value)
    dis, ghidra, graphs, calls = (extensions[key] for key in
                                  ("binarylab.disassembly", "binarylab.ghidra", "binarylab.cfg", "binarylab.call_graph"))
    for row in (ghidra, graphs, calls):
        _verify(type(row["version"]) is int and row["version"] == 1 and row["engine_version"] == "12.2"
                and row["source_binary_id"] == binary_id)
    for row in (graphs, calls):
        _verify(type(row["export_version"]) is int and row["export_version"] == 3
                and row["networkx_version"] == "3.7" and row["effective_limits"] == effective)
    _verify(type(dis["version"]) is int and dis["version"] == 1
            and dis["capstone_version"] == ghidra["capstone_version"] == "5.0.9"
            and dis["global_instruction_limit"] >= 0 and ghidra["export_complete"] is True
            and ghidra["analysis_status"] == "COMPLETE" and ghidra["runtime_address"] is None
            and ghidra["java_runtime"] == "25.0.5.1+2-LTS" and ghidra["language"] == "x86:LE:64:default")
    return engines, dis, ghidra, graphs, calls


def functions(analysis, ghidra, calls, layout, effective):
    by_id = indexed(analysis.get("functions"), "id", effective["functions"])
    details = indexed(ghidra["function_details"], "id", effective["functions"])
    nodes = indexed(calls["nodes"], "id", effective["functions"])
    _verify(nodes.keys() == details.keys()
            and ghidra["observed_function_count"] == len(details)
            and ghidra["normalized_function_count"] == len(by_id)
            and by_id.keys() == {k for k, d in details.items() if d["interpretation"] == "analysis_candidate"})
    delta = ghidra["program_to_normalized_delta"]
    _verify(type(delta) is int and -UINT64_MAX <= delta <= UINT64_MAX)
    regions = {}
    for key, row in by_id.items():
        detail, node = details[key], nodes[key]
        raw = location(detail["program_entry"], "ram")
        entry = location(row["entry"], layout.space)
        old_identity = call_graph._identity("function", analysis["binary_id"], detail["program_entry"])
        _verify(key == f"ghidra-ram-{raw:x}" and raw - delta == entry and detail["normalized_entry"] == row["entry"]
                and node["binary_scoped_id"] == old_identity and node["category"] == "internal"
                and node["program_entry"] == detail["program_entry"] and detail["external"] is False
                and row["name"] == detail["name"] == node["name"]
                and detail["file_offset"] == address("file_offset", layout.executable_offset(entry, 1)))
        spans = row["ranges"]
        raw_regions = detail["ranges"]
        _verify((spans is None) == (raw_regions is None))
        region = []
        if spans is not None:
            spans = sorted(items(spans, 128), key=lambda item: interval(item, layout.space))
            raw_regions = sorted(items(raw_regions, 128), key=lambda item: _address(item["program_start"]))
            _verify(len(spans) == len(raw_regions))
            for part, original in zip(spans, raw_regions, strict=True):
                low, high = interval(part, layout.space)
                _verify(original["normalized_span"] == part and original["program_space"] == "ram"
                        and _address(original["program_start"]) - delta == low
                        and original["size_bytes"] == high - low
                        and original["file_offset"] == address("file_offset", layout.executable_offset(low, high-low)))
                region.append((low, high))
            _verify(detail["body_count"] == sum(high-low for low, high in region)
                    and (not region or any(low <= entry < high for low, high in region)))
        regions[key] = merged(region)
    return by_id, nodes, regions


def instruction_features(dis, ghidra, data, layout, regions, effective, configured_instruction_limit):
    spans = sorted((low, high, key) for key, bits in regions.items() for low, high in bits)
    _verify(all(left[1] <= right[0] for left, right in pairwise(spans)))
    starts = [s[0] for s in spans]
    retained, coverage, range_ids, reasons = (defaultdict(container) for container in (Counter, list, set, set))
    sources = indexed(dis["ranges"], "id", 64)
    comparisons = indexed(ghidra["comparisons"], "range_id", 64)
    _verify(comparisons.keys() <= sources.keys())
    _verify(type(dis["global_instruction_limit"]) is int
            and dis["global_instruction_limit"] == configured_instruction_limit
            and dis["max_range_instructions"] == 256 and dis["max_range_bytes"] == 4096
            and dis["status"] in {"COMPLETE", "PARTIAL", "UNKNOWN"})
    observed = {}
    retained_sites = set()
    instruction_calls = defaultdict(set)
    observed_count = 0
    for key, region in sources.items():
        start = location(region["requested_start"], layout.space)
        end = location(region["requested_end"], layout.space)
        total = region["requested_bytes"]
        _verify(type(total) is int and 1 <= total <= 4096 and end - start == total
                and region["origin"] in {"readelf-symbol", "verified-pe-boundary"})
        offset = layout.executable_offset(start, total)
        _verify(location(region["file_offset"], "file_offset") == offset)
        cursor = start
        insns = sorted(items(region["instructions"], 256), key=lambda ins: location(ins["address"], layout.space))
        observed_count += len(insns)
        _verify(observed_count <= effective["instructions"])
        _verify(type(region["instruction_count"]) is int and len(insns) == region["instruction_count"])
        _instruction_comparison(insns, comparisons.get(key), layout.space)
        affected = set()
        for ins in insns:
            ip, size = location(ins["address"], layout.space), ins["size_bytes"]
            _verify(ip == cursor and fits(ip - start, size, total) and 1 <= size <= 15
                    and ins["range_id"] == key and ins["source_engine"] == "capstone"
                    and ins["source_version"] == "5.0.9" and isinstance(ins["mnemonic"], str)
                    and MNEMONIC.fullmatch(ins["mnemonic"].lower()) is not None)
            mnemonic = ins["mnemonic"].lower()
            raw_offset = offset + ip - start
            _verify(ins["bytes_hex"] == data[raw_offset:raw_offset + size].hex())
            cursor += size
            _verify(ip not in observed or observed[ip] == (cursor, mnemonic))
            observed[ip] = (cursor, mnemonic)
            index = bisect_right(starts, ip) - 1
            if index >= 0 and spans[index][0] <= ip < spans[index][1]:
                _, owner_end, owner = spans[index]
                affected.add(owner)
                if cursor > owner_end:
                    reasons[owner].add("INSTRUCTION_CROSSES_OBSERVED_BODY")
                    continue
                if ip not in retained_sites:
                    retained_sites.add(ip)
                    coverage[owner].append((ip, cursor))
                    retained[owner][mnemonic] += 1
                    if mnemonic in {"call", "lcall"}:
                        instruction_calls[owner].add(ip)
                range_ids[owner].add(key)
        decoded = location(region["decoded_end"], layout.space)
        _verify(decoded == cursor and region["decoded_bytes"] == cursor - start
                and type(region["partial"]) is bool and region["partial"] == (cursor != end)
                and region["status"] == ("COMPLETE" if cursor == end else "PARTIAL"))
        if cursor != end:
            _verify(location(region["first_undecoded"], layout.space) == cursor)
            for owner in affected:
                reasons[owner].add("TRUNCATED_DECODE")
                if reason := region.get("reason"):
                    _verify(isinstance(reason, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", reason))
                    reasons[owner].add(reason)
        else:
            _verify(region["first_undecoded"] is None)
    merged((ip, stop) for ip, (stop, _) in observed.items())
    _verify(type(dis["observed_instruction_count"]) is int and dis["observed_instruction_count"] == observed_count)
    result = {}
    for key, body in regions.items():
        exact = merged(coverage[key])
        status = "COMPLETE" if body and exact == body else "PARTIAL" if exact else "UNKNOWN"
        if status != "COMPLETE":
            reasons[key].add("INSTRUCTION_BODY_PARTIAL" if exact else "NO_VERIFIED_INSTRUCTIONS")
            if dis.get("reason") == "NO_OBSERVED_SYMBOL_BOUNDARIES":
                reasons[key].add("NO_OBSERVED_SYMBOL_BOUNDARIES")
        result[key] = {"status": status, "source": CAPSTONE, "limitations": sorted(reasons[key]),
                       "count": sum(retained[key].values()) if exact else None,
                       "histogram": dict(sorted(retained[key].items())) if exact else None,
                       "coverage": [span(layout.space, low, high - low) for low, high in exact] if exact else None,
                       "range_ids": sorted(range_ids[key])}
    return result, instruction_calls


def _instruction_comparison(insns, comparison, space):
    if comparison is None:
        return
    # Consistency check for the separately produced Part 08 observations. The
    # feature histogram still uses the original Capstone mnemonic.
    def form(row):
        return location(row["address"], space), row["size_bytes"], _mnemonic(row["mnemonic"]), row["bytes_hex"]

    observed = {form(row) for row in insns}
    capstone = (
        [form(row) for row in items(comparison["matched"], 256)]
        + [form(row) for row in items(comparison["missing"], 256)]
        + [form(row["capstone"]) for row in items(comparison["divergent"], 256)]
    )
    _verify(len(capstone) == len(observed) and set(capstone) == observed)


def _inside(regions, start, size):
    return any(lo <= start < start + size <= hi for lo, hi in regions)


def _limits(row, counters, maximum):
    values = [row[key] for key in counters]
    _verify(all(type(value) is int and 0 <= value <= maximum for value in values) and sum(values) <= maximum)


def graph_features(analysis, graphs, nodes, functions_by_id, regions, layout, delta, effective):
    core = indexed(analysis.get("cfgs") or [], "function_id", effective["functions"])
    index = indexed(graphs["graphs"], "function_id", effective["functions"])
    _verify(core.keys() == index.keys() & functions_by_id.keys() and index.keys() <= nodes.keys()
            and all(nodes[k]["category"] != "external" for k in index)
            and type(graphs["export_limited"]) is bool and type(graphs["function_or_selection_limited"]) is bool)
    _limits(graphs, ("cfg_instructions_examined", "comparison_instructions_exported"), effective["instructions"])
    _limits(graphs, ("observed_blocks",), effective["blocks"])
    _limits(graphs, ("exported_edge_records",), effective["edges"])
    _limits(graphs, ("exact_duplicate_edges",), graphs["exported_edge_records"])
    block_count = edge_count = 0
    result = {}
    for key, graph in index.items():
        blocks = indexed(graph["blocks"], "id", effective["blocks"])
        edges = items(graph["edges"], effective["edges"])
        block_count += len(blocks)
        edge_count += len(edges)
        _verify(block_count <= effective["blocks"] and edge_count <= effective["edges"])
        authorized = set()
        all_spans = []
        for block_id, block in blocks.items():
            raw = location(block["program_entry"], "ram")
            _verify(block_id == f"{key}-block-{raw:x}" and block["function_id"] == key
                    and type(block["verified"]) is bool and type(block["body_member"]) is bool)
            original = []
            for part in items(block["ranges"], 128):
                start, size = location(part["program_start"], "ram"), part["size_bytes"]
                _verify(fits(start, size, UINT64_MAX) and size > 0)
                original.append((start, start + size))
                if block["verified"]:
                    _verify(key in regions and block["body_member"] and _inside(regions[key], start-delta, size)
                            and part["normalized_span"] == span(layout.space, start-delta, size)
                            and part["file_offset"] == address("file_offset", layout.executable_offset(start-delta, size)))
                    all_spans.append((start-delta, start-delta+size))
            bounds = merged(original)
            entries = [location(entry, "ram") for entry in items(block["program_entries"], 128)]
            _verify(raw in entries and len(entries) == len(set(entries))
                    and all(_inside(bounds, entry, 1) for entry in entries))
            if block["verified"]:
                _verify(block["entry"] == address(layout.space, raw-delta))
                authorized.add(block_id)
            else:
                _verify(block["entry"] is None)
        measurements = merged(all_spans)
        edge_keys = set()
        for row in edges:
            source = blocks.get(row["source_block_id"])
            _verify(source is not None)
            location(row["program_site"], "ram")
            if row["classification"] == "internal":
                _verify(row["source_block_id"] in authorized and row["target_block_id"] in authorized)
                site = location(row["evidence_address"], layout.space)
                _verify(location(row["program_site"], "ram") - delta == site
                        and any(_inside([interval(part["normalized_span"], layout.space)], site, 1)
                                for part in source["ranges"]))
                target = blocks[row["target_block_id"]]
                _verify(row["program_reference"] in target["program_entries"]
                        and row["program_target"] in target["program_entries"])
            evidence_key = (row["source_block_id"], row["kind"], _raw_key(row["program_site"]),
                            _raw_key(row["program_target"]), _raw_key(row["program_reference"]), row["flow_type"])
            _verify(evidence_key not in edge_keys)
            edge_keys.add(evidence_key)
        _verify(graph["status"] in {"COMPLETE", "PARTIAL", "UNAVAILABLE"} and type(graph["body_covered"]) is bool
                and (graph["entry_id"] is None or graph["entry_id"] in blocks))
        if graph["status"] == "COMPLETE":
            _verify(not graphs["export_limited"] and graph["body_covered"]
                    and key in regions and bool(regions[key]) and measurements == regions[key]
                    and graph["entry_id"] in authorized)
        if graph["entry_id"] in authorized:
            _verify(blocks[graph["entry_id"]]["entry"] == functions_by_id[key]["entry"])
        recalculated = cfg._graph_result(key, list(blocks.values()), edges, graph["entry_id"],
                                        partial=graph["status"] != "COMPLETE")
        _verify(all(graph[field] == recalculated[field] for field in ("status", "metrics", "edge_classifications")))
        if key in core:
            projected = cfg._project(key, graph)
            reported = core[key]
            _verify(reported["status"] == projected["status"]
                    and indexed(reported["blocks"], "id", effective["blocks"])
                    == indexed(projected["blocks"], "id", effective["blocks"])
                    and sorted(map(_edge_projection, reported["edges"])) == sorted(map(_edge_projection, projected["edges"])))
        if key in functions_by_id:
            status = graph["status"] if authorized else "UNKNOWN"
            reasons = set(items(graph["limitations"], 32))
            if not authorized:
                reasons.add("NO_VERIFIED_CFG")
            elif status == "PARTIAL":
                reasons.add("CFG_FLOW_OR_COVERAGE_PARTIAL")
            result[key] = {"status": status, "source": CFG, "limitations": sorted(reasons),
                           "nodes": len(authorized) if authorized else None,
                           "edges": recalculated["metrics"]["unique_internal_edges"] if authorized else None}
    _verify(block_count == graphs["observed_blocks"]
            and edge_count + graphs["exact_duplicate_edges"] == graphs["exported_edge_records"])
    return result, {k for k, row in index.items() if row["status"] == "COMPLETE"}


def _edge_projection(edge):
    return edge["source_block_id"], edge["target_block_id"] or "", edge["kind"]


def _raw_key(raw):
    if raw is None:
        return None
    _keys(raw, "space value")
    _verify(isinstance(raw["space"], str))
    return raw["space"], _address(raw["value"])


def _safe_budget(calls, graphs, effective):
    _limits(calls, ("cfg_edge_records", "reference_records"), effective["edges"])
    _limits(calls, ("unverified_source_records", "duplicate_reference_records"), calls["reference_records"])
    _limits(calls, ("comparison_instructions", "listing_instructions"), effective["instructions"])
    _verify(calls["cfg_edge_records"] == graphs["exported_edge_records"]
            and calls["listing_instructions"] == graphs["cfg_instructions_examined"]
            and calls["comparison_instructions"] == graphs["comparison_instructions_exported"])
    flags = calls["coverage_limits"]
    _keys(flags, "cfg references functions_or_comparison")
    _verify(all(type(flag) is bool for flag in flags.values()) and calls["budget_limited"] is any(flags.values())
            and flags["cfg"] is graphs["export_limited"]
            and flags["functions_or_comparison"] is graphs["function_or_selection_limited"]
            and (not flags["references"] or calls["cfg_edge_records"] + calls["reference_records"] == effective["edges"]))
    return not calls["budget_limited"] and calls["unverified_source_records"] == 0


def _match_projection(core, detailed):
    _verify(core.keys() == detailed.keys())
    for key, row in core.items():
        _verify(all(value == detailed[key].get(field) for field, value in row.items()))


def call_features(analysis, calls, graphs, function_refs, regions, instructions, instruction_calls,
                  complete_graphs, layout, delta, data, effective):
    complete_budget = _safe_budget(calls, graphs, effective)
    observed_calls = indexed(calls["calls"], "id", effective["edges"])
    xrefs = indexed(calls["xrefs"], "id", effective["edges"])
    core_calls = indexed(analysis.get("calls") or [], "id", effective["edges"])
    core_xrefs = indexed(analysis.get("xrefs") or [], "id", effective["edges"])
    _match_projection(core_calls, observed_calls)
    _match_projection(core_xrefs, xrefs)
    _verify(len(xrefs) + calls["unverified_source_records"] + calls["duplicate_reference_records"]
            == calls["reference_records"])
    paired = set()
    sites = defaultdict(lambda: defaultdict(set))
    for key, row in xrefs.items():
        caller = row["function_id"]
        ip = location(row["source"], layout.space)
        size = row["instruction_size_bytes"]
        _verify(caller in function_refs and fits(ip, size, UINT64_MAX) and 1 <= size <= 15
                and _inside(regions[caller], ip, size) and location(row["program_site"], "ram") - delta == ip
                and location(row["site_file_offset"], "file_offset") == layout.executable_offset(ip, size)
                and row["engine_version"] == "12.2"
                and row["site_id"] == call_graph._identity("site", analysis["binary_id"], caller, row["program_site"]))
        if row["kind"] == "call":
            paired.add(key)
        raw = _raw_key(row["program_reference"])
        mapped = row["mapped_reference"]
        status = row["reference_resolution"]
        if mapped is not None:
            dest = location(mapped, layout.space)
            _verify(raw == ("ram", dest + delta) and status == "mapped"
                    and location(row["reference_file_offset"], "file_offset") == layout.translate(dest, 1))
        else:
            _verify(row["reference_file_offset"] is None and status != "mapped"
                    and (status == "external") == (raw is not None and raw[0] == "EXTERNAL")
                    and (status == "unresolved") == (raw is None))
    used = set()
    entries = {entry["entry"]["value"]: key for key, entry in function_refs.items()}
    _verify(len(entries) == len(function_refs))
    for key, row in observed_calls.items():
        caller, callee = row["caller_id"], row["callee_id"]
        link = row["xref_id"]
        _verify(link in paired and link not in used and key == call_graph._identity("call", analysis["binary_id"], link))
        used.add(link)
        reference = xrefs[link]
        _verify(caller == reference["function_id"] and row["site"] == reference["source"]
                and row["target"] == reference["target"] and row["site_id"] == reference["site_id"]
                and row["program_reference"] == reference["program_reference"]
                and row["resolution"] == reference["resolution"] and row["mnemonic"] == reference["mnemonic"] == "call"
                and row["flow_type"] in call_graph._CALLS)
        ip = location(row["site"], layout.space)
        offset = location(reference["site_file_offset"], "file_offset")
        size = reference["instruction_size_bytes"]
        kind, resolution, actual_callee = call_graph._call_resolution(
            data[offset:offset+size], ip, {"target": reference["program_reference"]}, reference["mapped_reference"],
            reference["reference_resolution"], entries, delta)
        _verify((kind, resolution, actual_callee) == (row["kind"], row["resolution"], callee)
                and (row["target"] == function_refs[callee]["entry"] if callee else row["target"] is None))
        sites[caller][kind].add(ip)
        if resolution == "unresolved":
            sites[caller]["unresolved"].add(ip)
    _verify(used == paired and calls["metrics"] == call_graph._metrics(
        list(function_refs), list(observed_calls.values()), list(xrefs.values())))
    result = {}
    for key in function_refs:
        grouped = sites[key]
        reconciled = instruction_calls[key] == grouped["direct"] | grouped["indirect"] | grouped["unknown"]
        full = (analysis.get("calls") is not None and analysis.get("xrefs") is not None
                and complete_budget and key in complete_graphs and instructions[key]["status"] == "COMPLETE"
                and reconciled)
        status = "COMPLETE" if full else "PARTIAL" if any(grouped.values()) else "UNKNOWN"
        reasons = [] if full else ["CALL_SCOPE_NOT_FULLY_OBSERVED"]
        if instructions[key]["status"] == "COMPLETE" and not reconciled:
            reasons.append("CALL_SITE_COVERAGE_MISMATCH")
        if not complete_budget:
            reasons.append("REFERENCE_LIMIT_OR_UNVERIFIED_SOURCES")
        if grouped["unresolved"]:
            reasons.append("UNRESOLVED_CALL_TARGETS")
        result[key] = {"status": status, "source": CALL, "limitations": sorted(reasons),
                       **{kind: len(grouped[kind]) if status != "UNKNOWN" else None
                          for kind in ("direct", "indirect", "unresolved", "unknown")}}
    return result
