"""CFG evidence, graph semantics and publication contracts."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_ghidra import DATA, DIGEST, ROOT, START, header, observation

from src.binarylab import cfg, ghidra
from src.binarylab.adapters.ghidra_process import GhidraError, GhidraToolchain
from src.binarylab.config import load_config
from src.binarylab.ingest import ingest_fixture

LIMITS = {"functions": 3, "instructions": 256, "file_bytes": 4096, "sections": 96, "blocks": 16, "edges": 32}
FUNCTION = f"ghidra-ram-{START:x}"


def loc(offset, space="ram"):
    return {"space": space, "value": hex(START + offset)}


def region(offset, size):
    return {"space": "ram", "start": loc(offset)["value"], "size": size}


def block(offset, *ranges, owner=0):
    return {"kind": "block", "function": loc(owner), "entry": loc(offset), "entries": [loc(offset)],
            "ranges": list(ranges) or [region(offset, 2)]}


def edge(source, kind, target=None, *, site=None, target_space="ram"):
    destination = None if target is None else loc(target, target_space)
    flow_type = {"branch": "UNCONDITIONAL_JUMP", "fallthrough": "FALL_THROUGH", "indirect": "COMPUTED_JUMP",
                 "unknown": "FLOW", "call": "UNCONDITIONAL_CALL", "return": "TERMINATOR",
                 "exceptional": "TERMINATOR", "terminal": "TERMINATOR"}[kind]
    return {"kind": "edge", "block": loc(source), "site": loc(source if site is None else site),
            "target": destination, "reference": destination, "flow": kind, "flow_type": flow_type}


def export(*rows, limited=False, cfg_instructions=0):
    footer = {"kind": "done", "functions": sum(row["kind"] == "function" for row in rows), "instructions": 0,
              "limited": False, "blocks": sum(row["kind"] == "block" for row in rows),
              "edges": sum(row["kind"] == "edge" for row in rows), "cfg_instructions": cfg_instructions,
              "cfg_limited": limited}
    return b"".join(json.dumps(row).encode() + b"\n" for row in (header() | {"version": 2}, *rows, footer))


def document():
    return {"extensions": {"binarylab.disassembly": {"ranges": [], "capstone_version": "5.0.9"}}}


def normalize(raw, **limits):
    evidence = SimpleNamespace(declared_format="ELF64", binary_id="sha256:" + DIGEST)
    return cfg._normalize(raw, DATA, evidence, document(), LIMITS | limits)


def branch_rows():
    return (observation(), block(0), edge(0, "branch", 8), block(8), edge(8, "return"))


class CFGExportTests(unittest.TestCase):
    def test_directed_graph_uses_discontiguous_function_ranges(self):
        functions, _, core, detail = normalize(export(*branch_rows()))
        graph = detail["graphs"][0]
        self.assertEqual(core[0]["function_id"], functions[0]["id"])
        self.assertEqual(core[0]["status"], "COMPLETE")
        self.assertEqual([item["span"] for item in core[0]["blocks"]], functions[0]["ranges"])
        self.assertEqual(graph["metrics"], {"nodes": 2, "unique_internal_edges": 1, "observed_edge_records": 2,
                                            "weak_components": 1, "has_cycle": False, "self_loops": 0})
        self.assertEqual(core[0]["edges"][0]["target_block_id"], core[0]["blocks"][1]["id"])
        self.assertEqual(graph["edges"][0]["evidence_address"], functions[0]["entry"])

    def test_duplicate_records_and_different_edge_kinds(self):
        head, tail = (observation(), block(0)), (block(8), edge(8, "return"))
        branch, fallthrough = edge(0, "branch", 8), edge(0, "fallthrough", 8)
        _, _, _, first = normalize(export(*head, branch, fallthrough, branch, *tail))
        _, _, _, second = normalize(export(*head, fallthrough, branch, branch, *tail))
        self.assertEqual(first, second)
        self.assertEqual(first["graphs"][0]["metrics"]["unique_internal_edges"], 1)
        self.assertEqual(first["graphs"][0]["metrics"]["observed_edge_records"], 3)
        self.assertEqual(first["exact_duplicate_edges"], 1)

    def test_rejects_duplicate_blocks_and_invalid_raw_records(self):
        cases = ((block(0), block(0)), (block(0, owner=4),), (block(0), edge(8, "branch", 0)),
                 (block(0), edge(0, "branch", 0, site=4)), (block(0, region(0, 0)),),
                 (block(0, region(0, 4), region(2, 2)),), (block(0), block(1)),
                 (block(0) | {"entry": loc(0, "stack")},), (block(0), edge(0, "branch", 8, target_space="register")))
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
                normalize(export(observation(), *rows))

    def test_discontiguous_block_is_only_projected_in_extension(self):
        raw = export(observation(), block(0, region(0, 2), region(8, 2)), edge(0, "return", site=8))
        _, _, core, detail = normalize(raw)
        self.assertEqual(len(detail["graphs"][0]["blocks"][0]["ranges"]), 2)
        self.assertEqual(detail["graphs"][0]["metrics"]["nodes"], 1)
        self.assertEqual(core[0]["status"], "PARTIAL")
        self.assertEqual(core[0]["blocks"], [])

    def test_boundary_violation_retains_raw_range_and_reason(self):
        _, _, core, detail = normalize(export(observation(), block(0, region(0, 10))))
        graph = detail["graphs"][0]
        self.assertIn("BLOCK_CROSSES_FUNCTION_BODY", graph["limitations"])
        self.assertFalse(graph["blocks"][0]["body_member"])
        self.assertIsNone(graph["blocks"][0]["ranges"][0]["normalized_span"])
        self.assertEqual(core[0]["blocks"], [])
        self.assertEqual(graph["status"], "UNAVAILABLE")

    def test_indirect_unknown_external_call_and_exceptional_are_separate(self):
        raw = export(observation(), block(0), edge(0, "branch", 8), edge(0, "indirect"), edge(0, "unknown"),
                     edge(0, "branch", 18, target_space="EXTERNAL"), edge(0, "call", 0), edge(0, "exceptional"))
        _, _, core, detail = normalize(raw)
        graph = detail["graphs"][0]
        self.assertEqual(graph["edge_classifications"], {"call": 1, "exceptional": 1, "external": 1, "unresolved": 3})
        self.assertEqual({item["kind"] for item in core[0]["edges"]}, {"branch", "indirect", "unknown"})
        self.assertTrue(all(item["target_block_id"] is None for item in graph["edges"]))
        self.assertEqual(graph["status"], "PARTIAL")
        self.assertIsNone(graph["complexity"])

    def test_cross_function_destination_has_no_internal_reference(self):
        other = observation() | {"entry": loc(16)["value"], "ranges": [region(16, 2)], "body_count": 2}
        _, _, core, detail = normalize(export(observation(), other, block(0), edge(0, "branch", 16),
                                              block(16, owner=16), edge(16, "return")))
        self.assertEqual(detail["graphs"][0]["edges"][0]["classification"], "interprocedural")
        self.assertIsNone(detail["graphs"][0]["edges"][0]["target_block_id"])
        self.assertEqual(core[0]["edges"], [])

    def test_multiple_entries_leave_complexity_unavailable(self):
        head = block(0) | {"entries": [loc(0), loc(1)]}
        _, _, _, detail = normalize(export(observation(), head, edge(0, "branch", 8), block(8), edge(8, "return")))
        graph = detail["graphs"][0]
        self.assertIn("MULTIPLE_BLOCK_ENTRY_ADDRESSES", graph["limitations"])
        self.assertEqual(graph["status"], "PARTIAL")
        self.assertIsNone(graph["complexity"])

    def test_global_block_edge_and_instruction_limits(self):
        raw = export(*branch_rows(), cfg_instructions=4)
        for limits in ({"blocks": 1}, {"edges": 1}, {"instructions": 3}):
            with self.subTest(limits=limits), self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
                normalize(raw, **limits)
        _, _, _, detail = normalize(export(*branch_rows(), limited=True), blocks=2, edges=2)
        self.assertTrue(detail["export_limited"])
        self.assertEqual(detail["graphs"][0]["status"], "PARTIAL")
        self.assertIsNone(detail["graphs"][0]["complexity"])

    def test_incomplete_timeout_oversized_or_wrong_version(self):
        raw = export(*branch_rows())
        for invalid, code in (
            (b'{"kind":"timeout"}\n', "GHIDRA_ANALYSIS_TIMEOUT"),
            (raw[:raw.rfind(b"\n", 0, -1) + 1], "GHIDRA_INCOMPLETE_EXPORT"),
            (raw.replace(b'"version": 2', b'"version": 1'), "GHIDRA_INVALID_EXPORT"),
            (b"x" * (4 * 1024 * 1024 + 1), "GHIDRA_EXPORT_LIMIT"),
            (b"x" * (64 * 1024 + 1) + b"\n", "GHIDRA_EXPORT_RECORD_LIMIT"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(GhidraError, code):
                normalize(invalid)

    def test_rejects_inconsistent_flow_types_and_destination_entries(self):
        for transfer in (edge(0, "branch", 8) | {"flow_type": "COMPUTED_CALL"},
                         edge(0, "fallthrough", 8) | {"flow_type": "TERMINATOR"},
                         edge(0, "branch", 8) | {"reference": loc(0)}, edge(0, "branch")):
            with self.subTest(transfer=transfer), self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
                normalize(export(observation(), block(0), transfer, block(8), edge(8, "return")))

    def test_rejects_unrelated_block_and_malformed_export_order_or_footer(self):
        row = branch_rows()
        raw = export(*row)
        for data in (export(observation(), block(16)), export(row[0], row[2], row[1], *row[3:]),
                     raw + b'{"kind":"unexpected"}\n', raw.replace(b'"edges": 2', b'"edges": 1')):
            with self.subTest(data=data[-100:]), self.assertRaisesRegex(
                GhidraError, "GHIDRA_(?:INVALID|INCOMPLETE)_EXPORT",
            ):
                normalize(data)

    def test_parallel_internal_transfers_leave_complexity_unavailable(self):
        raw = export(observation(), block(0), edge(0, "branch", 8), edge(0, "fallthrough", 8),
                     block(8), edge(8, "return"))
        _, _, _, detail = normalize(raw)
        graph = detail["graphs"][0]
        self.assertEqual(graph["status"], "COMPLETE")
        self.assertEqual(graph["metrics"]["unique_internal_edges"], 1)
        self.assertIsNone(graph["complexity"])

    def test_observed_transfer_into_secondary_function_entry_prevents_complexity(self):
        other = observation() | {"entry": loc(16)["value"], "ranges": [region(16, 2)], "body_count": 2}
        raw = export(observation(), other, block(0), edge(0, "branch", 8), block(8), edge(8, "return"),
                     block(16, owner=16), edge(16, "branch", 8))
        _, _, _, detail = normalize(raw)
        graph = detail["graphs"][0]
        self.assertIn("OBSERVED_SECONDARY_FUNCTION_ENTRY", graph["limitations"])
        self.assertEqual(graph["status"], "PARTIAL")
        self.assertIsNone(graph["complexity"])

    def test_terminating_call_prevents_complexity_even_with_observed_return(self):
        ending = edge(8, "call", 32) | {"flow_type": "COMPUTED_CALL_TERMINATOR"}
        _, _, _, detail = normalize(export(*branch_rows(), ending))
        graph = detail["graphs"][0]
        self.assertIn("TERMINATING_CALL_OUTSIDE_CFG", graph["limitations"])
        self.assertEqual(graph["status"], "PARTIAL")
        self.assertIsNone(graph["complexity"])


class CFGGraphTests(unittest.TestCase):
    def make_block(self, name):
        return {"id": f"{FUNCTION}-block-{name}", "function_id": FUNCTION, "verified": True,
                "entry": {"space": "elf_link_va", "value": "0x1"}}

    def graph(self, names, relationships, returns=(), *, partial=False):
        nodes = [self.make_block(name) for name in names]
        edges = [{"source_block_id": self.make_block(left)["id"], "target_block_id": self.make_block(right)["id"],
                  "classification": "internal", "kind": "branch"} for left, right in relationships]
        edges.extend({"source_block_id": self.make_block(name)["id"], "target_block_id": None,
                      "classification": "return", "kind": "return"} for name in returns)
        result = cfg._graph_result(FUNCTION, nodes, edges, nodes[0]["id"], partial=partial)
        return result | {"blocks": nodes, "edges": edges, "function_id": FUNCTION}

    def test_booklet_observed_and_synthetic_complexity_counts(self):
        graph = self.graph(("entry", "negative", "check", "large", "small"),
                           (("entry", "negative"), ("entry", "check"), ("check", "large"), ("check", "small")),
                           ("negative", "large", "small"))
        self.assertEqual(graph["metrics"], {"nodes": 5, "unique_internal_edges": 4, "observed_edge_records": 7,
                                            "weak_components": 1, "has_cycle": False, "self_loops": 0})
        self.assertEqual(graph["complexity"], {"nodes": 6, "edges": 7, "weak_components": 1, "value": 3,
                                              "synthetic_exit_nodes": 1, "synthetic_return_edges": 3})
        self.assertEqual(len(cfg.render_graph(graph)["nodes"]), 5)
        self.assertEqual(len(cfg.render_graph(graph)["edges"]), 4)

    def test_self_loop_is_a_valid_cycle(self):
        graph = self.graph(("entry", "loop", "exit"), (("entry", "loop"), ("loop", "loop"), ("loop", "exit")), ("exit",))
        self.assertEqual(graph["status"], "COMPLETE")
        self.assertTrue(graph["metrics"]["has_cycle"])
        self.assertEqual(graph["metrics"]["self_loops"], 1)
        self.assertEqual(graph["complexity"]["value"], 2)

    def test_disconnected_or_unproven_exits_make_complexity_unknown(self):
        graph = self.graph(("entry", "orphan"), (), ("entry", "orphan"))
        self.assertEqual(graph["metrics"]["weak_components"], 2)
        self.assertEqual(graph["status"], "PARTIAL")
        self.assertIsNone(graph["complexity"])
        self.assertIsNone(self.graph(("entry",), (("entry", "entry"),))["complexity"])
        self.assertIsNone(self.graph(("entry",), (), ("entry",), partial=True)["complexity"])

    def test_rejects_missing_endpoints_duplicates_and_foreign_ownership(self):
        for names, links in ((("entry", "entry"), ()), (("entry",), (("missing", "entry"),)),
                             (("entry",), (("entry", "missing"),))):
            with self.subTest(names=names, links=links), self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
                self.graph(names, links)
        foreign = self.make_block("foreign") | {"function_id": "foreign"}
        with self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
            cfg._graph_result(FUNCTION, [foreign], [], foreign["id"], partial=False)

    def test_safe_label_and_200_node_display_threshold(self):
        graph = self.graph(tuple(str(n) for n in range(200)), ())
        view = cfg.render_graph(graph, '<script>"{{name}}"</script>\x1b')
        self.assertEqual(view["display"], "graph")
        self.assertEqual(len(view["nodes"]), 200)
        self.assertEqual(view["label"], "&lt;script&gt;&quot;{{name}}&quot;&lt;/script&gt;\\u001b")
        graph["blocks"].append(self.make_block("overflow"))
        self.assertEqual(cfg.render_graph(graph)["display"], "summary")
        self.assertNotIn("nodes", cfg.render_graph(graph))
        with self.assertRaises(ValueError):
            cfg.render_graph(graph, max_nodes=201)

    def test_structured_renderer_keeps_dot_unicode_and_controls_as_data(self):
        graph = self.graph(("entry",), (), ("entry",))
        view = cfg.render_graph(graph, 'digraph { a -> "ç" }\n<svg>\u202e\t')
        self.assertEqual(view["label"],
                         "digraph { a -&gt; &quot;ç&quot; }\\u000a&lt;svg&gt;\\u202e\\u0009")
        self.assertEqual(view["edges"], [])


class CFGPublicationTests(unittest.TestCase):
    def test_cfg_refuses_incomplete_timeout_and_replaced_snapshot(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "fixtures").mkdir()
            shutil.copyfile(ROOT / "fixtures/manifest.schema.json", root / "fixtures/manifest.schema.json")
            source = root / "workspace/fixtures/inert.bin"
            source.parent.mkdir(parents=True)
            source.write_bytes(DATA)
            (source.parent / "manifest-part02.json").write_text(json.dumps({
                "schema_version": "1.0.0", "fixtures": [{
                    "id": "part09-inert", "path": "workspace/fixtures/inert.bin", "expected_size": len(DATA),
                    "expected_sha256": DIGEST, "format": "ELF64", "architecture": "x86_64", "platform": "linux",
                    "authorization": {"kind": "self_authored", "reference": "synthetic contract bytes"},
                    "source": {"path": "fixtures/src/inert.c", "sha256": "a" * 64},
                    "build": {"compiler": "synthetic", "compiler_version": "test", "flags": [],
                              "expected_source_functions": []},
                }],
            }), encoding="utf-8")
            config = load_config(ROOT / "configs/default.toml")
            evidence = ingest_fixture("part09-inert", repository=root, config=config)
            toolchain = GhidraToolchain(root, root)

            def replace_snapshot(*_args, **_kwargs):
                replacement = evidence.snapshot_path.with_suffix(".replacement")
                replacement.write_bytes(DATA)
                replacement.chmod(0o400)
                replacement.replace(evidence.snapshot_path)
                return export(*branch_rows()), {}

            with (patch.object(GhidraToolchain, "validate"),
                  patch.object(ghidra.disassembly, "analyze_snapshot", side_effect=lambda *a, **k: document()),
                  patch.object(ghidra, "run_export") as runner):
                runner.return_value = b'{"kind":"header"}\n', {}
                with self.assertRaisesRegex(GhidraError, "GHIDRA_INCOMPLETE_EXPORT"):
                    cfg.analyze_snapshot(evidence, repository=root, config=config, toolchain=toolchain)
                self.assertEqual(runner.call_args.kwargs, {"cfg": True})
                runner.side_effect = GhidraError("GHIDRA_WORKER_TIMEOUT")
                with self.assertRaisesRegex(GhidraError, "GHIDRA_WORKER_TIMEOUT"):
                    cfg.analyze_snapshot(evidence, repository=root, config=config, toolchain=toolchain)
                runner.side_effect = replace_snapshot
                with self.assertRaisesRegex(GhidraError, "GHIDRA_SNAPSHOT_INTEGRITY_MISMATCH"):
                    cfg.analyze_snapshot(evidence, repository=root, config=config, toolchain=toolchain)
