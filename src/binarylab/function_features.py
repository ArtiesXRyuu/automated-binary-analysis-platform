"""Produce and read deterministic function data from approved static analysis evidence."""

import hashlib
import io
import json
import os
import re
from bisect import bisect_right
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from referencing import Registry

from . import _function_feature_evidence as source
from . import call_graph
from ._resources import data_file
from .adapters.ghidra_process import GhidraError
from .errors import IngestError
from .evidence import IngestionEvidence
from .ingest import open_verified_snapshot, require_snapshot_approval
from .manifest import _invalid_constant, _unique_keys

VERSION = "1.0.0"
MAX_BYTES = 32 * 1024 * 1024
_SCHEMA_ROOT = data_file("schemas", "analysis-v1.json").parent


class FeatureExportError(ValueError):
    """A bounded evidence or feature contract rejection."""


def _require(condition):
    if not condition:
        raise FeatureExportError("FUNCTION_FEATURE_INVALID_CONTRACT")


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")


def payload_sha256(payload: dict) -> str:
    return hashlib.sha256(_canonical(payload)).hexdigest()


@lru_cache(maxsize=2)
def _validator(name: str):
    schema = json.loads((_SCHEMA_ROOT / name).read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, registry=Registry())


def _read(raw: bytes, maximum: int, schema: str) -> dict:
    if type(raw) is not bytes or len(raw) > maximum:
        raise FeatureExportError("FUNCTION_FEATURE_BYTE_LIMIT")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys, parse_constant=_invalid_constant)
        _validator(schema).validate(doc)
    except (ValueError, RecursionError, ValidationError):
        raise FeatureExportError("FUNCTION_FEATURE_INVALID_DOCUMENT") from None
    return doc


def _forensics(layout, evidence):
    metadata = layout.metadata
    return {
        "module_id": evidence.binary_id, "address_space": layout.space, "build_id": layout.build_id,
        "runtime_mapping": None,
        "source": {"engine": "binarylab", "version": "1", "definition": "independent-static-file-mapping-v1"},
        "limitations": [] if layout.build_reason is None else [layout.build_reason],
        "sections": sorted(metadata["sections"], key=lambda row: row["id"]),
        "segments": sorted(metadata.get("segments", []), key=lambda row: row["id"]),
        "mappings": sorted(layout.mappings, key=lambda row: row["id"]),
    }


def _extract(document, data, evidence, limits):
    layout = source.Layout(data, evidence, limits)
    effective = {key: min(limits[key], maximum) for key, maximum in source.LIMITS.items()}
    engines, dis, ghidra, graphs, calls = source.source_identity(document, evidence, layout, effective)
    functions, nodes, ranges = source.functions(document, ghidra, calls, layout, effective)
    instructions, instruction_calls = source.instruction_features(
        dis, ghidra, data, layout, ranges, effective, limits["instructions"])
    delta = ghidra["program_to_normalized_delta"]
    metrics, complete = source.graph_features(document, graphs, nodes, functions, ranges, layout, delta, effective)
    sites = source.call_features(document, calls, graphs, functions, ranges, instructions, instruction_calls, complete,
                                 layout, delta, data, effective)
    rows = []
    for key, function in functions.items():
        body = function["ranges"]
        graph = metrics.get(key, {"status": "UNKNOWN", "source": source.CFG, "limitations": ["NO_VERIFIED_CFG"],
                                  "nodes": None, "edges": None})
        measures = (instructions[key], graph, sites[key])
        status = _function_status(measures)
        limitations = _function_limitations(body, measures)
        rows.append({"id": call_graph._identity("function", evidence.binary_id, function["entry"]),
                     "core_id": key, "previous_binary_scoped_id": nodes[key]["binary_scoped_id"],
                     "name": function["name"], "entry": function["entry"],
                     "body_ranges": sorted(body, key=lambda row: source.interval(row, layout.space))
                     if body is not None else None, "body_source": source.BODY, "status": status,
                     "limitations": limitations, "instructions": instructions[key], "cfg": graph, "calls": sites[key]})
    codes = {row["code"] for row in source.items(document["limitations"], 128)}
    if len(functions) < len(nodes):
        codes.add("UNAVAILABLE_FUNCTION_CANDIDATES_OMITTED")
    if any(node["category"] == "unresolved" for node in nodes.values()):
        codes.add("FUNCTION_MAPPING_UNRESOLVED")
    if graphs["export_limited"] or graphs["function_or_selection_limited"]:
        codes.add("FUNCTION_OR_CFG_LIMIT")
    payload = {
        "binary": {"id": evidence.binary_id, "format": evidence.declared_format, "architecture": "x86_64",
                   "isa": "x86:LE:64", "address_space": layout.space, "size_bytes": evidence.size_bytes},
        "analysis": {"status": "PARTIAL", "configuration_sha256": evidence.config_sha256,
                     "engines": [engines[key] for key in sorted(engines)], "limitations": sorted(codes),
                     "graph_engine": {"name": "networkx", "version": "3.7"},
                     "limits": effective | {"report_bytes": min(limits["report_bytes"], MAX_BYTES)}},
        "functions": sorted(rows, key=lambda row: (int(row["entry"]["value"], 16), row["id"])),
        "forensics": _forensics(layout, evidence),
    }
    return {"schema_version": VERSION, "run": {"id": evidence.run_id}, "payload": payload,
            "payload_sha256": payload_sha256(payload)}


def export_features(analysis: bytes, evidence: IngestionEvidence, *, repository: Path, config: dict) -> bytes:
    """Project evidence from the accepted Part 10 pipeline onto the feature contract."""
    try:
        limits = config["limits"]
        maximum = min(limits["report_bytes"], MAX_BYTES)
        document = _read(analysis, maximum, "analysis-v1.json")
        require_snapshot_approval(evidence, repository)
        with (io.BytesIO() as snapshot,
              open_verified_snapshot(evidence, repository=repository, config=config, output=snapshot) as fd):
            original = os.fstat(fd)
            report = _extract(document, snapshot.getvalue(), evidence, limits)
            with open_verified_snapshot(evidence, repository=repository, config=config) as checked:
                if not os.path.samestat(original, os.fstat(checked)):
                    raise FeatureExportError("FUNCTION_FEATURE_SNAPSHOT_CHANGED")
        result = _canonical(report)
        read_features(result, max_bytes=maximum)
        return result
    except FeatureExportError:
        raise
    except (IngestError, GhidraError, OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError,
            RecursionError):
        raise FeatureExportError("FUNCTION_FEATURE_INVALID_SOURCE") from None


def _function_status(measures):
    states = {row["status"] for row in measures}
    return next(iter(states)) if len(states) == 1 else "PARTIAL"


def _function_limitations(body, measures):
    codes = {code for row in measures for code in row["limitations"]}
    if not body:
        codes.add("BODY_RANGES_UNAVAILABLE")
    return sorted(codes)


def _metric(metric, counts):
    values = [metric[key] for key in counts]
    if metric["status"] == "UNKNOWN":
        _require(all(value is None for value in values) and bool(metric["limitations"]))
    else:
        _require(all(value is not None for value in values))
        _require(metric["status"] == "COMPLETE" or bool(metric["limitations"]))


def _validate_functions(payload):
    binary = payload["binary"]
    space, binary_id = binary["address_space"], binary["id"]
    ids, refs, former = set(), set(), set()
    last = -1
    bounds = []
    mappings = sorted((*source.interval(item["virtual_span"], space), item["executable"])
                      for item in payload["forensics"]["mappings"])
    mapping_starts = [row[0] for row in mappings]
    maximum_ends = [0]
    for _, end, _ in mappings:
        maximum_ends.append(max(end, maximum_ends[-1]))

    def executable(start, end):
        index = bisect_right(mapping_starts, start) - 1
        return (index >= 0 and mappings[index][2] and end <= mappings[index][1]
                and maximum_ends[index] <= start
                and (index + 1 == len(mappings) or end <= mapping_starts[index + 1]))

    instructions_total = blocks_total = edges_total = 0
    for row in payload["functions"]:
        entry = source.location(row["entry"], space)
        raw_entry = re.fullmatch(r"ghidra-ram-(0|[1-9a-f][0-9a-f]{0,15})", row["core_id"], re.ASCII)
        _require(entry > last and row["id"] not in ids and row["core_id"] not in refs
                 and row["previous_binary_scoped_id"] not in former
                 and row["id"] == call_graph._identity("function", binary_id, row["entry"]) and executable(entry, entry+1)
                 and raw_entry is not None and row["previous_binary_scoped_id"] == call_graph._identity(
                     "function", binary_id, {"space": "ram", "value": "0x" + raw_entry[1]}))
        ids.add(row["id"])
        refs.add(row["core_id"])
        former.add(row["previous_binary_scoped_id"])
        last = entry
        body = [source.interval(part, space) for part in row["body_ranges"] or []]
        _require(body == sorted(body) and all(executable(start, end) for start, end in body)
                 and (not body or any(start <= entry < end for start, end in body)))
        bounds.extend(body)
        instructions, cfg, calls = (row[key] for key in ("instructions", "cfg", "calls"))
        measures = (instructions, cfg, calls)
        _require(row["status"] == _function_status(measures)
                 and row["limitations"] == _function_limitations(body, measures))
        _require(row["body_source"] == source.BODY and instructions["source"] == source.CAPSTONE
                 and cfg["source"] == source.CFG and calls["source"] == source.CALL)
        _metric(instructions, ("count", "histogram", "coverage"))
        _metric(cfg, ("nodes", "edges"))
        _metric(calls, ("direct", "indirect", "unresolved", "unknown"))
        histogram, count = instructions["histogram"], instructions["count"]
        if count is None:
            _require(not instructions["range_ids"])
        else:
            _require(body and count > 0 and instructions["range_ids"]
                     and instructions["range_ids"] == sorted(set(instructions["range_ids"]))
                     and count == sum(histogram.values()))
            coverage = [source.interval(item, space) for item in instructions["coverage"]]
            body_scope = source.merged(body)
            covered = sum(end - start for start, end in coverage)
            _require(coverage == source.merged(coverage)
                     and all(any(low <= start < end <= high for low, high in body_scope) for start, end in coverage)
                     and count <= covered <= 15 * count
                     and (instructions["status"] == "COMPLETE") == (coverage == body_scope))
            instructions_total += count
        if cfg["nodes"] is not None:
            _require(body and 0 < cfg["nodes"] <= sum(end-start for start, end in body)
                     and cfg["edges"] <= cfg["nodes"] ** 2)
            blocks_total += cfg["nodes"]
            edges_total += cfg["edges"]
        if calls["direct"] is not None:
            all_sites = calls["direct"] + calls["indirect"] + calls["unknown"]
            edges_total += all_sites
            _require(body and calls["unresolved"] <= all_sites <= sum(end-start for start,end in body)
                     and (calls["status"] == "COMPLETE" or all_sites > 0))
            if calls["status"] == "COMPLETE":
                _require(instructions["status"] == "COMPLETE" and cfg["status"] == "COMPLETE" and all_sites <= count)
    source.merged(bounds)
    limits = payload["analysis"]["limits"]
    _require(len(ids) <= limits["functions"] and instructions_total <= limits["instructions"]
             and blocks_total <= limits["blocks"] and edges_total <= limits["edges"])


def _validate_forensics(payload):
    binary, info = payload["binary"], payload["forensics"]
    space = binary["address_space"]
    _require(info["module_id"] == binary["id"] and info["address_space"] == space
             and (space == "elf_link_va") == (binary["format"] == "ELF64")
             and (binary["format"] == "ELF64" or info["build_id"] is None)
             and (info["build_id"] is not None or bool(info["limitations"])))
    regions = {}
    for collection in ("sections", "segments"):
        rows = info[collection]
        _require(collection != "segments" or not rows or binary["format"] == "ELF64")
        _require([row["id"] for row in rows] == sorted({row["id"] for row in rows}))
        for row in rows:
            _require(row["id"] not in regions)
            regions[row["id"]] = row
            if row["file_span"]:
                _require(source.interval(row["file_span"], "file_offset")[1] <= binary["size_bytes"])
            if row["virtual_span"]:
                source.interval(row["virtual_span"], space)
    mappings = info["mappings"]
    _require([row["id"] for row in mappings] == sorted({row["id"] for row in mappings}))
    for row in mappings:
        region = regions.get(row["id"])
        _require(region is not None and region["file_span"] and region["virtual_span"]
                 and (binary["format"] != "ELF64" or region.get("kind") == "PT_LOAD"))
        start, end = source.interval(row["file_span"], "file_offset")
        va, va_end = source.interval(row["virtual_span"], space)
        before = source.interval(region["file_span"], "file_offset")
        virtual = source.interval(region["virtual_span"], space)
        _require(start == before[0] and end <= before[1] and va == virtual[0] and va_end <= virtual[1]
                 and end-start == va_end-va
                 and row["executable"] == bool(row["flags"] & (1 if space == "elf_link_va" else 0x20000000)))


def read_features(raw: bytes, *, max_bytes: int = MAX_BYTES) -> dict:
    """Read the supported major version and independently check payload invariants."""
    if type(max_bytes) is not int or not 0 <= max_bytes <= MAX_BYTES:
        raise FeatureExportError("FUNCTION_FEATURE_BYTE_LIMIT")
    report = _read(raw, max_bytes, "function-features-v1.json")
    try:
        payload = report["payload"]
        _require(report["payload_sha256"] == payload_sha256(payload)
                 and len(raw) <= payload["analysis"]["limits"]["report_bytes"])
        engines = payload["analysis"]["engines"]
        versions = {row["name"]: row["version"] for row in engines}
        mandatory = {key: value for key, value in source.ENGINES.items() if key != "capstone"}
        _require([row["name"] for row in engines] == sorted(versions)
                 and versions in (mandatory, source.ENGINES)
                 and ("capstone" in versions
                      or all(row["instructions"]["status"] == "UNKNOWN" for row in payload["functions"])))
        _validate_functions(payload)
        _validate_forensics(payload)
    except (GhidraError, KeyError, TypeError, ValueError, RecursionError) as error:
        if isinstance(error, FeatureExportError):
            raise
        raise FeatureExportError("FUNCTION_FEATURE_INVALID_CONTRACT") from None
    return report


def read_diffing_input(raw: bytes) -> dict:
    """Return validated static function data for a future Diffing consumer."""
    document = read_features(raw)
    payload = document["payload"]
    return {"schema_version": document["schema_version"], "binary": payload["binary"],
            "analysis": payload["analysis"], "functions": payload["functions"]}


def read_forensics_input(raw: bytes) -> dict:
    """Return validated static module evidence for a future Forensics consumer."""
    document = read_features(raw)
    payload = document["payload"]
    return {"schema_version": document["schema_version"], "binary": payload["binary"],
            "analysis": payload["analysis"], "module": payload["forensics"]}
