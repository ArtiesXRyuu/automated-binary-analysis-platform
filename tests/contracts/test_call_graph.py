"""Validate call and reference evidence with inert export records."""

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_cfg import LIMITS, block, document, edge, loc, region
from test_ghidra import DATA, ROOT, header, observation

from src.binarylab import call_graph, ghidra
from src.binarylab.adapters.ghidra_process import GhidraError, GhidraToolchain
from src.binarylab.config import load_config
from src.binarylab.ingest import ingest_fixture


def function(site, length, *, name="candidate", thunk=False):
    return observation() | {"entry": loc(site)["value"], "name": name, "thunk": thunk,
                            "ranges": [region(site, length)], "body_count": length}


def ref(site, payload, target, *, block_start=0, category="call", ref_type="UNCONDITIONAL_CALL"):
    is_call = category == "call"
    return {
        "kind": "reference", "block": loc(block_start), "site": loc(site), "size": len(payload),
        "bytes": payload.hex(), "flow": "UNCONDITIONAL_CALL" if is_call else "FALL_THROUGH",
        "mnemonic": "call" if is_call else "mov", "category": category, "type": ref_type,
        "target": target, "operand": 0 if target else None, "read": ref_type == "READ",
        "write": False, "library": None, "symbol": None,
    }


def direct(site, target):
    return b"\xe8" + (target - site - 5).to_bytes(4, "little", signed=True)


def patched_bytes(*observations):
    data = bytearray(DATA)
    for site, payload in observations:
        data[0x80 + site:0x80 + site + len(payload)] = payload
    return bytes(data)


def export(rows, data, *, version=3, limited=False, footer_updates=None):
    count = {kind: sum(row["kind"] == kind for row in rows)
             for kind in ("function", "instruction", "block", "edge", "reference")}
    footer = {"kind": "done", "functions": count["function"], "instructions": count["instruction"],
              "limited": False, "blocks": count["block"], "edges": count["edge"],
              "cfg_instructions": count["reference"], "cfg_limited": False, "references": count["reference"],
              "references_limited": limited}
    footer.update(footer_updates or {})
    metadata = header() | {"version": version, "sha256": hashlib.sha256(data).hexdigest()}
    return b"".join(json.dumps(row).encode() + b"\n" for row in (metadata, *rows, footer))


def normalize(rows, data, *, limits=None, **options):
    report = document() | {"limitations": []}
    evidence = SimpleNamespace(declared_format="ELF64", binary_id="sha256:" + hashlib.sha256(data).hexdigest())
    call_graph._normalize(export(rows, data, **options), data, evidence, report, LIMITS | (limits or {}))
    return report, report["extensions"]["binarylab.call_graph"]


def direct_graph(target=16, *, thunk=False):
    payload = direct(0, target)
    rows = [function(0, 5), function(16, 2, name="callee", thunk=thunk), block(0, region(0, 5)),
            ref(0, payload, loc(target)), block(16, owner=16)]
    return rows, patched_bytes((0, payload))


class CallEvidenceTests(unittest.TestCase):
    def test_direct_call_links_only_to_verified_entry_and_keeps_thunk(self):
        rows, data = direct_graph(thunk=True)
        report, graph = normalize(rows, data)
        call = graph["calls"][0]
        self.assertEqual((call["kind"], call["resolution"], call["callee_thunk"]), ("direct", "internal", True))
        self.assertEqual(call["target"], report["xrefs"][0]["target"])
        self.assertIsNotNone(report["calls"][0]["callee_id"])
        rows, data = direct_graph(17)
        report, graph = normalize(rows, data)
        self.assertEqual(graph["calls"][0]["resolution"], "unresolved")
        self.assertIsNone(report["calls"][0]["callee_id"])
        self.assertIsNone(report["calls"][0]["target"])
        self.assertIsNotNone(graph["calls"][0]["mapped_reference"])

    def test_direct_reference_inconsistent_with_instruction_is_rejected(self):
        rows, data = direct_graph()
        rows[3] = rows[3] | {"target": loc(17)}
        with self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
            normalize(rows, data)
        jump = b"\xe9" + direct(0, 16)[1:]
        rows[3] = ref(0, jump, loc(16))
        with self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
            normalize(rows, patched_bytes((0, jump)))

    def test_direct_instruction_without_reference_does_not_invent_a_callee(self):
        rows, data = direct_graph()
        rows[3] = ref(0, direct(0, 16), None, ref_type=None)
        _, graph = normalize(rows, data)
        call = graph["calls"][0]
        self.assertEqual((call["kind"], call["resolution"]), ("direct", "unresolved"))
        self.assertIsNone(call["callee_id"])
        self.assertIsNone(call["target"])

    def test_indirect_call_requires_a_complete_modrm_encoding(self):
        for raw in ("ffd0", "ff155f2f0000", "ff542408", "ff1c2501020304"):
            payload = bytes.fromhex(raw)
            item = ref(0, payload, None, ref_type=None) | {"flow": "COMPUTED_CALL"}
            report, _ = normalize([function(0, len(payload)), block(0, region(0, len(payload))), item],
                                  patched_bytes((0, payload)))
            self.assertEqual(report["calls"][0]["kind"], "indirect")
        for raw in ("ffd8", "ffd090", "ff15", "ff14", "ff1425010203", "ff20"):
            payload = bytes.fromhex(raw)
            item = ref(0, payload, None, ref_type=None) | {"flow": "COMPUTED_CALL"}
            with self.subTest(raw=raw), self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
                normalize([function(0, len(payload)), block(0, region(0, len(payload))), item],
                          patched_bytes((0, payload)))

    def test_rejects_overlapping_instruction_observations(self):
        rows, data = direct_graph()
        overlap = ref(1, b"\x90", loc(16), category="data", ref_type="READ")
        with self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
            normalize([*rows[:4], overlap, rows[4]], data)

    def test_rejects_conflicting_call_reference_presence_at_one_site(self):
        rows, data = direct_graph()
        missing = ref(0, direct(0, 16), None, ref_type=None)
        for left, right in ((rows[3], missing), (missing, rows[3])):
            with self.subTest(left=left), self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
                normalize([*rows[:3], left, right, rows[4]], data)

    def test_recursion_and_distinct_sites_on_a_single_pair(self):
        first, second, recursion = direct(0, 16), direct(5, 16), direct(16, 16)
        data = patched_bytes((0, first), (5, second), (16, recursion))
        rows = [function(0, 10), function(16, 5), block(0, region(0, 10)),
                ref(0, first, loc(16)), ref(5, second, loc(16)), block(16, region(16, 5), owner=16),
                ref(16, recursion, loc(16), block_start=16)]
        report, graph = normalize(rows, data)
        self.assertEqual(graph["metrics"]["unique_internal_pairs"], 2)
        self.assertEqual(graph["metrics"]["recursion_self_edges"], 1)
        self.assertEqual(graph["metrics"]["unique_call_sites"], 3)
        self.assertEqual(len({item["id"] for item in report["calls"]}), 3)
        self.assertEqual(sum(left["source"] == left["target"] for left in call_graph.render_graph(graph)["edges"]), 1)

    def test_preserves_distinct_refs_and_drops_only_exact_duplicates(self):
        payload = b"\xff\xd0"
        data = patched_bytes((0, payload))
        first = ref(0, payload, loc(16), ref_type="COMPUTED_CALL") | {"flow": "COMPUTED_CALL"}
        second = first | {"target": loc(17)}
        start = [function(0, 2), block(0)]
        _, first_graph = normalize([*start, first, second, first], data)
        _, second_graph = normalize([*start, second, first, first], data)
        self.assertEqual(first_graph, second_graph)
        self.assertEqual(first_graph["duplicate_reference_records"], 1)
        self.assertEqual(first_graph["metrics"]["unique_call_sites"], 1)
        self.assertEqual(first_graph["metrics"]["unresolved_calls"], 2)
        self.assertEqual({item["callee_id"] for item in first_graph["calls"]}, {None})

    def test_binary_scoped_ids_are_stable_and_independent_of_names(self):
        rows, data = direct_graph()
        _, graph = normalize(rows, data)
        rows[0] = rows[0] | {"name": "renamed"}
        _, renamed = normalize(rows, data)
        self.assertEqual(graph["nodes"][0]["binary_scoped_id"], renamed["nodes"][0]["binary_scoped_id"])
        self.assertEqual(graph["calls"][0]["id"], renamed["calls"][0]["id"])
        _, different = normalize(rows, patched_bytes((0, direct(0, 16)), (31, b"\x5b")))
        self.assertNotEqual(graph["nodes"][0]["binary_scoped_id"], different["nodes"][0]["binary_scoped_id"])
        self.assertNotEqual(graph["calls"][0]["site_id"], different["calls"][0]["site_id"])

    def test_external_and_unresolved_call_keep_null_callee(self):
        data = patched_bytes((0, b"\xff\xd0"), (2, b"\xff\xd3"))
        external = ref(0, b"\xff\xd0", loc(1, "EXTERNAL"), ref_type="COMPUTED_CALL") | {
            "flow": "COMPUTED_CALL", "library": "fixture-library", "symbol": "fixture-symbol"}
        unresolved = ref(2, b"\xff\xd3", None, ref_type=None) | {"flow": "COMPUTED_CALL"}
        report, graph = normalize([function(0, 4), block(0, region(0, 4)), external, unresolved], data)
        first, second = graph["calls"]
        self.assertEqual(first["resolution"], "external")
        self.assertEqual(first["symbol"], "fixture-symbol")
        self.assertEqual(second["resolution"], "unresolved")
        self.assertTrue(all(item["callee_id"] is None and item["target"] is None for item in report["calls"]))

    def test_data_jump_and_unknown_stay_outside_call_graph(self):
        data = patched_bytes((0, b"\x90\x90\x90"))
        read = ref(0, b"\x90", loc(18), category="data", ref_type="READ")
        jump = ref(1, b"\x90", loc(16), category="jump", ref_type="COMPUTED_CALL") | {
            "mnemonic": "jmp", "flow": "COMPUTED_CALL_TERMINATOR"}
        unknown = ref(2, b"\x90", loc(42, "stack"), category="unknown", ref_type="INDIRECTION")
        report, graph = normalize([function(0, 3), block(0, region(0, 3)), read, jump, unknown], data)
        self.assertEqual(report["calls"], [])
        self.assertEqual(graph["metrics"]["xrefs_by_category"], {"data": 1, "jump": 1, "unknown": 1})
        self.assertIsNone(report["xrefs"][-1]["target"])
        self.assertEqual(graph["xrefs"][-1]["resolution"], "unsupported_address_space")
        self.assertIsNotNone(graph["xrefs"][0]["reference_file_offset"])

    def test_unmapped_target_does_not_receive_a_file_offset(self):
        data = patched_bytes((0, b"\x90"))
        item = ref(0, b"\x90", loc(1024), category="data", ref_type="READ")
        report, graph = normalize([function(0, 2), block(0), item], data)
        self.assertIsNone(report["xrefs"][0]["target"])
        self.assertIsNone(graph["xrefs"][0]["reference_file_offset"])
        self.assertEqual(graph["xrefs"][0]["resolution"], "unmapped_or_virtual")

    def test_rejects_unknown_owners_conflicting_instruction_or_outside_source(self):
        rows, data = direct_graph()
        cases = [
            [*rows[:3], rows[3] | {"block": loc(16)}, rows[4]],
            [*rows[:3], rows[3] | {"site": loc(1)}, rows[4]],
            [*rows[:3], rows[3] | {"bytes": "90" * 5}, rows[4]],
            [*rows[:3], rows[3], rows[3] | {"bytes": "90" * 5}, rows[4]],
            [*rows[:2], rows[2] | {"function": loc(48)}, *rows[3:]],
        ]
        for case in cases:
            with self.subTest(case=case), self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
                normalize(case, data)

    def test_non_executable_or_non_file_backed_source_omits_reference(self):
        payload = direct(0, 16)
        data = patched_bytes((0, payload))
        separate = loc(32)["value"]
        raw = export([function(0, 5), function(32, 2), block(0, region(0, 5)), ref(0, payload, loc(16))], data)
        for offset in (None, 0x80):
            original = raw.splitlines()
            metadata = json.loads(original[0])
            mapping = metadata["mappings"][0]
            metadata["mappings"] = [mapping | {"size": 32, "execute": False, "offset": offset},
                                    mapping | {"start": separate, "size": 32, "offset": 0xa0}]
            export_rows = b"\n".join([json.dumps(metadata).encode(), *original[1:]]) + b"\n"
            evidence = SimpleNamespace(declared_format="ELF64", binary_id="sha256:" + hashlib.sha256(data).hexdigest())
            report = document() | {"limitations": []}
            call_graph._normalize(export_rows, data, evidence, report, LIMITS)
            self.assertEqual(report["calls"], [])
            self.assertEqual(report["xrefs"], [])
            self.assertEqual(report["extensions"]["binarylab.call_graph"]["unverified_source_records"], 1)

    def test_shared_edge_budget_and_completed_partial_evidence(self):
        rows, data = direct_graph()
        rows.insert(3, edge(0, "branch", 16))
        _, graph = normalize(rows, data, limits={"edges": 2}, limited=True)
        self.assertTrue(graph["budget_limited"])
        self.assertEqual(graph["reference_records"], 1)
        self.assertEqual(graph["cfg_edge_records"], 1)
        with self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
            normalize(rows, data, limits={"edges": 1})
        with self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
            normalize(rows, data, limits={"edges": 3}, limited=True)
        report, empty = normalize([rows[0]], data, limits={"edges": 0}, limited=True)
        self.assertTrue(empty["budget_limited"])
        self.assertEqual(report["calls"], [])

    def test_rejects_invalid_version_count_order_and_trailing_records(self):
        rows, data = direct_graph()
        evidence = SimpleNamespace(declared_format="ELF64", binary_id="sha256:" + hashlib.sha256(data).hexdigest())
        raw = export(rows, data)
        for invalid in (export(rows, data, version=2), raw[:-1], raw + b'{"kind":"next"}\n',
                        export(rows, data, footer_updates={"references": 2}),
                        export(rows, data, footer_updates={"cfg_instructions": 0}),
                        export([*rows[:2], rows[3], rows[2], rows[4]], data)):
            with self.subTest(invalid=invalid[-80:]), self.assertRaisesRegex(
                GhidraError, "GHIDRA_(?:INVALID|INCOMPLETE)_EXPORT",
            ):
                call_graph._normalize(invalid, data, evidence, document(), LIMITS)

    def test_graph_rejects_unknown_caller_or_callee_before_adding_nodes(self):
        for caller, callee in (("absent", "known"), ("known", "absent")):
            with self.assertRaisesRegex(GhidraError, "GHIDRA_INVALID_EXPORT"):
                call_graph._metrics(["known"], [{"caller_id": caller, "callee_id": callee,
                                                "resolution": "internal"}], [])

    def test_safe_rendering_cap_leaves_accepted_evidence_intact(self):
        rows, data = direct_graph()
        rows[0] = rows[0] | {"name": '<script>"{{name}}"</script>'}
        _, graph = normalize(rows, data)
        view = call_graph.render_graph(graph)
        self.assertEqual(view["nodes"][0]["label"], "&lt;script&gt;&quot;{{name}}&quot;&lt;/script&gt;")
        graph["nodes"] *= 100
        self.assertEqual(len(call_graph.render_graph(graph)["nodes"]), 200)
        graph["nodes"].append(graph["nodes"][0])
        self.assertNotIn("nodes", call_graph.render_graph(graph))
        with self.assertRaises(ValueError):
            call_graph.render_graph(graph, max_nodes=201)
        self.assertEqual(len(graph["calls"]), 1)


class PublicationTests(unittest.TestCase):
    def test_timeout_incomplete_export_and_replaced_snapshot_prevent_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory)
            (repository / "fixtures").mkdir()
            shutil.copyfile(ROOT / "fixtures/manifest.schema.json", repository / "fixtures/manifest.schema.json")
            source = repository / "workspace/fixtures/inert.bin"
            source.parent.mkdir(parents=True)
            source.write_bytes(DATA)
            digest = hashlib.sha256(DATA).hexdigest()
            (source.parent / "manifest-part02.json").write_text(json.dumps({"schema_version": "1.0.0", "fixtures": [
                {"id": "part10-inert", "path": "workspace/fixtures/inert.bin", "expected_size": len(DATA),
                 "expected_sha256": digest, "format": "ELF64", "architecture": "x86_64", "platform": "linux",
                 "authorization": {"kind": "self_authored", "reference": "synthetic contract bytes"},
                 "source": {"path": "fixtures/src/inert.c", "sha256": "a" * 64},
                 "build": {"compiler": "synthetic", "compiler_version": "test", "flags": [],
                           "expected_source_functions": []}},
            ]}), encoding="utf-8")
            config = load_config(ROOT / "configs/default.toml")
            evidence = ingest_fixture("part10-inert", repository=repository, config=config)
            tools = GhidraToolchain(repository, repository)

            def replace_snapshot(*args, **kwargs):
                replacement = evidence.snapshot_path.with_suffix(".replacement")
                replacement.write_bytes(DATA)
                replacement.chmod(0o400)
                replacement.replace(evidence.snapshot_path)
                return b"", {}

            with (patch.object(GhidraToolchain, "validate"),
                  patch.object(ghidra.disassembly, "analyze_snapshot", return_value=document()),
                  patch.object(ghidra, "run_export") as run):
                for failure in ("GHIDRA_INCOMPLETE_EXPORT", "GHIDRA_WORKER_TIMEOUT",
                                "GHIDRA_SNAPSHOT_INTEGRITY_MISMATCH"):
                    run.return_value = b'{"kind":"header"}\n', {}
                    run.side_effect = { "GHIDRA_WORKER_TIMEOUT": GhidraError(failure),
                                        "GHIDRA_SNAPSHOT_INTEGRITY_MISMATCH": replace_snapshot}.get(failure)
                    with self.subTest(failure=failure), self.assertRaisesRegex(GhidraError, failure):
                        call_graph.analyze_snapshot(evidence, repository=repository, config=config, toolchain=tools)
                    self.assertEqual(run.call_args.kwargs, {"xrefs": True})
