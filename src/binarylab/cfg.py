"""Analyze manifest-approved snapshots with bounded static control-flow graphs."""

from collections import Counter
from html import escape
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import networkx as nx

from .adapters.cfg_evidence import (
    CORE_KINDS,
    PROVENANCE,
    TERMINATING_CALL_TYPES,
    observations,
    read_export,
)
from .adapters.ghidra_evidence import _verify, normalize_rows
from .adapters.ghidra_process import GhidraError, GhidraToolchain
from .evidence import IngestionEvidence
from .ghidra import _analyze_snapshot

NETWORKX_VERSION = "3.7"
DISPLAY_NODES = 200


def analyze_snapshot(evidence: IngestionEvidence, *, repository: Path, config: dict,
                     toolchain: GhidraToolchain) -> dict:
    """Run the reviewed function and CFG exporter once on an approved snapshot."""
    _require_networkx()
    return _analyze_snapshot(evidence, repository=repository, config=config, toolchain=toolchain, cfg=True)


def _require_networkx() -> None:
    try:
        installed = version("networkx")
    except PackageNotFoundError:
        raise GhidraError("CFG_NETWORKX_VERSION_MISMATCH") from None
    if installed != NETWORKX_VERSION or nx.__version__ != NETWORKX_VERSION:
        raise GhidraError("CFG_NETWORKX_VERSION_MISMATCH")


def _graph_result(function_id: str, blocks: list, edges: list, entry_id: str | None, *, partial: bool) -> dict:
    verified = {block["id"] for block in blocks if block["verified"]}
    observed = {block["id"] for block in blocks}
    _verify(len(observed) == len(blocks) and all(block["function_id"] == function_id
            and block["id"].startswith(function_id + "-block-") for block in blocks))
    pairs = set()
    parallel_transfers = False
    returns = set()
    classifications = Counter()
    for edge in edges:
        source, target, kind = edge["source_block_id"], edge["target_block_id"], edge["classification"]
        _verify(source in observed)
        classifications[kind] += 1
        if kind == "internal":
            _verify(source in verified and target in verified and edge["kind"] in CORE_KINDS - {"unknown"})
            parallel_transfers |= (source, target) in pairs
            pairs.add((source, target))
            partial |= edge["kind"] == "indirect"
        else:
            _verify(target is None)
            if kind == "return" and source in verified:
                returns.add(source)
            partial |= kind not in {"return", "call"} or edge.get("flow_type") in TERMINATING_CALL_TYPES

    graph = nx.DiGraph()
    graph.add_nodes_from(sorted(verified))
    graph.add_edges_from(sorted(pairs))
    partial |= (verified != observed or entry_id not in verified
                or any(node not in returns and graph.out_degree(node) == 0 for node in graph)
                or any(graph.out_degree(node) != 0 for node in returns))
    reachable = entry_id in verified and len(nx.descendants(graph, entry_id)) + 1 == len(graph)
    partial |= not reachable
    metrics = {
        "nodes": graph.number_of_nodes(), "unique_internal_edges": graph.number_of_edges(),
        "observed_edge_records": len(edges), "weak_components": nx.number_weakly_connected_components(graph),
        "has_cycle": not nx.is_directed_acyclic_graph(graph), "self_loops": nx.number_of_selfloops(graph),
    }
    complexity = None
    if not partial and not parallel_transfers and metrics["weak_components"] == 1 and returns:
        # Normalize known returns in a temporary graph only. None is reserved by NetworkX.
        exit_node = object()
        normalized = graph.copy()
        normalized.add_node(exit_node)
        normalized.add_edges_from((node, exit_node) for node in returns)
        if len(nx.ancestors(normalized, exit_node)) == len(graph):
            nodes, pairs = normalized.number_of_nodes(), normalized.number_of_edges()
            complexity = {"nodes": nodes, "edges": pairs, "weak_components": 1, "value": pairs - nodes + 2,
                          "synthetic_exit_nodes": 1, "synthetic_return_edges": len(returns)}
    return {"status": "UNAVAILABLE" if not verified else "PARTIAL" if partial else "COMPLETE",
            "metrics": metrics, "edge_classifications": dict(sorted(classifications.items())), "complexity": complexity}


def _alternate_entries(graphs: dict) -> set[str]:
    """Identify observed transfers from another function into a secondary entry."""
    entries = {}
    for graph in graphs.values():
        for block in graph["blocks"]:
            if block["verified"]:
                for entry in block["program_entries"]:
                    value = entry["value"]
                    entries[value] = None if value in entries else block
    alternate = set()
    for owner, graph in graphs.items():
        for edge in graph["edges"]:
            raw_target, reference = edge["program_target"], edge["program_reference"]
            if (edge["target_scope"] != "outside_function_body" or edge["evidence_address"] is None
                    or edge["kind"] not in {"branch", "indirect", "fallthrough", "call"}):
                continue
            block = entries.get(raw_target["value"])
            if block is None or block["function_id"] == owner:
                continue
            offset = int(reference["value"], 16)
            if not any(int(region["program_start"]["value"], 16) <= offset
                       < int(region["program_start"]["value"], 16) + region["size_bytes"] for region in block["ranges"]):
                continue
            target = graphs[block["function_id"]]
            if block["id"] != target["entry_id"] or block["program_entry"] != reference:
                alternate.add(block["function_id"])
    return alternate


def _project(function_id: str, graph: dict) -> dict:
    blocks = [{"id": block["id"], "span": block["ranges"][0]["normalized_span"]}
              for block in graph["blocks"] if block["verified"] and len(block["ranges"]) == 1]
    ids = {block["id"] for block in blocks}
    edge_keys = {}
    partial = graph["status"] != "COMPLETE" or len(blocks) != len(graph["blocks"])
    for edge in graph["edges"]:
        kind = edge["kind"]
        if kind not in CORE_KINDS or edge["source_block_id"] not in ids:
            continue
        if edge["classification"] not in {"internal", "unresolved"}:
            continue
        target = edge["target_block_id"]
        source = edge["source_block_id"]
        projected = target if target in ids else None
        edge_keys[source, projected, kind] = {"source_block_id": source, "target_block_id": projected, "kind": kind}
        partial |= target not in ids
    return {"function_id": function_id, "status": "PARTIAL" if partial else "COMPLETE",
            "blocks": blocks, "edges": list(edge_keys.values()), "provenance": PROVENANCE.copy()}


def _normalize(raw: bytes, data: bytes, evidence, document: dict, limits: dict) -> tuple:
    selected = len(document["extensions"]["binarylab.disassembly"]["ranges"])
    return _normalize_rows(*read_export(raw, limits, selected), data, evidence, document, limits)


def _normalize_rows(prior, rows, footer, effective, data, evidence, document, limits) -> tuple:
    functions, ghidra = normalize_rows(*prior, data, evidence, document, limits)
    observed, duplicates = observations(rows, footer, functions, ghidra)
    alternate = _alternate_entries(observed)
    graphs, core = [], []
    function_ids = {item["id"] for item in functions}
    for function_id, graph in observed.items():
        reasons = []
        if footer["cfg_limited"]:
            reasons.append("GLOBAL_CFG_BUDGET")
        if not graph["body_covered"]:
            reasons.append("BODY_COVERAGE_UNVERIFIED")
        if any(not block["body_member"] for block in graph["blocks"]):
            reasons.append("BLOCK_CROSSES_FUNCTION_BODY")
        if any(block["body_member"] and not block["verified"] for block in graph["blocks"]):
            reasons.append("BLOCK_EXECUTABLE_MAPPING_UNVERIFIED")
        if any(len(block["program_entries"]) != 1 for block in graph["blocks"]):
            reasons.append("MULTIPLE_BLOCK_ENTRY_ADDRESSES")
        if function_id in alternate:
            reasons.append("OBSERVED_SECONDARY_FUNCTION_ENTRY")
        result = _graph_result(function_id, graph["blocks"], graph["edges"], graph["entry_id"], partial=bool(reasons))
        if any(edge["kind"] == "indirect" or edge["classification"] not in {"internal", "return", "call"}
               for edge in graph["edges"]):
            reasons.append("UNSUPPORTED_OR_UNRESOLVED_FLOW")
        if any(edge["flow_type"] in TERMINATING_CALL_TYPES for edge in graph["edges"]):
            reasons.append("TERMINATING_CALL_OUTSIDE_CFG")
        if result["edge_classifications"].get("internal", 0) > result["metrics"]["unique_internal_edges"]:
            reasons.append("COMPLEXITY_PARALLEL_TRANSFERS")
        if result["status"] != "COMPLETE" and not reasons:
            reasons.append("ENTRY_OR_EXIT_COVERAGE_UNVERIFIED")
        detail = graph | result | {"function_id": function_id, "limitations": reasons, "provenance": PROVENANCE.copy()}
        graphs.append(detail)
        if function_id in function_ids:
            core.append(_project(function_id, detail))
    cfg = {
        "version": 1, "export_version": 2, "engine_version": ghidra["engine_version"],
        "networkx_version": NETWORKX_VERSION, "source_binary_id": evidence.binary_id,
        "coverage": "PARTIAL", "graphs": graphs, "effective_limits": effective,
        "export_limited": footer["cfg_limited"], "function_or_selection_limited": footer["limited"],
        "observed_blocks": footer["blocks"], "exported_edge_records": footer["edges"],
        "exact_duplicate_edges": duplicates, "cfg_instructions_examined": footer["cfg_instructions"],
        "comparison_instructions_exported": footer["instructions"],
    }
    return functions, ghidra, core, cfg


def render_graph(graph: dict, label: str | None = None, *, max_nodes: int = DISPLAY_NODES) -> dict:
    """Return structural data for a graph from the validated CFG extension."""
    if type(max_nodes) is not int or not 0 <= max_nodes <= DISPLAY_NODES:
        raise ValueError("max_nodes must be between 0 and 200")
    safe_label = escape(str(label or graph["function_id"])[:256])
    safe_label = "".join(char if char.isprintable() else f"\\u{ord(char):04x}" for char in safe_label)
    result = {"label": safe_label, "status": graph["status"], "metrics": dict(graph["metrics"])}
    if len(graph["blocks"]) > max_nodes:
        return result | {"display": "summary"}
    nodes = [{"id": block["id"], "label": escape(block["entry"]["value"])} for block in graph["blocks"]
             if block["verified"]]
    edges = [{"source": edge["source_block_id"], "target": edge["target_block_id"], "kind": edge["kind"]}
             for edge in graph["edges"] if edge["classification"] == "internal"]
    return result | {"display": "graph", "nodes": nodes, "edges": edges}
