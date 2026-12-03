"""Function feature producer and independent consumer contracts on inert evidence."""

import copy
import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from struct import pack
from types import SimpleNamespace
from uuid import uuid4

from test_call_graph import block, direct, edge, export, loc, patched_bytes, ref, region
from test_ghidra import ROOT, START, observation

from src.binarylab import call_graph
from src.binarylab._function_feature_evidence import _build_id
from src.binarylab.adapters import elf, elf_layout
from src.binarylab.adapters._span import address, span
from src.binarylab.config import config_sha256, load_config
from src.binarylab.function_features import (
    FeatureExportError,
    export_features,
    payload_sha256,
    read_diffing_input,
    read_features,
    read_forensics_input,
)
from src.binarylab.ingest import ingest_fixture

CONFIG = load_config(ROOT / "configs/default.toml")
SPACE = "elf_link_va"


def function(ranges):
    return observation() | {"ranges": [region(start, length) for start, length in ranges],
                            "body_count": sum(length for _, length in ranges)}


def selected(name, offset, source_bytes, steps, *, requested=None):
    start = START - 0x200000 + offset
    # The pinned synthetic Ghidra header uses a fixed mapping delta.
    instructions = []
    cursor = 0
    for mnemonic, size in steps:
        instructions.append({"address": address(SPACE, start + cursor), "size_bytes": size,
                             "bytes_hex": source_bytes[cursor:cursor + size].hex(), "mnemonic": mnemonic,
                             "operands": "", "range_id": name, "source_engine": "capstone",
                             "source_version": "5.0.9"})
        cursor += size
    requested = len(source_bytes) if requested is None else requested
    complete = cursor == requested
    return {"id": name, "origin": "readelf-symbol", "requested_start": address(SPACE, start),
            "requested_end": address(SPACE, start + requested), "file_offset": address("file_offset", 0x80 + offset),
            "instructions": instructions, "instruction_count": len(instructions), "requested_bytes": requested,
            "decoded_end": address(SPACE, start + cursor), "decoded_bytes": cursor,
            "first_undecoded": None if complete else address(SPACE, start + cursor),
            "partial": not complete, "status": "COMPLETE" if complete else "PARTIAL"}


def analysis(evidence, data, ranges, rows, *, examined=4, config=CONFIG):
    limits = config["limits"]
    layout = elf_layout.preflight(data, file_limit=limits["file_bytes"], section_limit=limits["sections"])
    doc = elf._normalize(layout, evidence)
    doc["engines"] += [{"name": "binarylab", "version": "1"}, {"name": "ghidra", "version": "12.2"}]
    if ranges:
        doc["engines"].append({"name": "capstone", "version": "5.0.9"})
    doc["extensions"]["binarylab.disassembly"] = {
        "ranges": ranges, "version": 1, "capstone_version": "5.0.9",
        "observed_instruction_count": sum(len(row["instructions"]) for row in ranges),
        "global_instruction_limit": limits["instructions"], "max_range_instructions": 256, "max_range_bytes": 4096,
        "status": "COMPLETE" if ranges and all(not row["partial"] for row in ranges) else
        ("PARTIAL" if ranges else "UNKNOWN"),
    }
    functions, ghidra = call_graph._normalize(export(rows, data, footer_updates={"cfg_instructions": examined}),
                                               data, evidence, doc, limits)
    doc["functions"] = functions
    doc["extensions"]["binarylab.ghidra"] = ghidra
    return doc


def encoded(doc):
    return json.dumps(doc, separators=(",", ":")).encode()


class FeatureProducerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "fixtures").mkdir()
        shutil.copyfile(ROOT / "fixtures/manifest.schema.json", self.root / "fixtures/manifest.schema.json")
        self.file = self.root / "workspace/fixtures/control"
        self.file.parent.mkdir(parents=True)

    def ingest(self, data, config=CONFIG):
        self.file.write_bytes(data)
        manifest = {"schema_version": "1.0.0", "fixtures": [{
            "id": "features-control", "path": "workspace/fixtures/control", "expected_size": len(data),
            "expected_sha256": hashlib.sha256(data).hexdigest(), "format": "ELF64", "architecture": "x86_64",
            "platform": "linux", "authorization": {"kind": "self_authored", "reference": "inert feature contract"},
            "source": {"path": "fixtures/src/control.c", "sha256": "a" * 64},
            "build": {"compiler": "synthetic", "compiler_version": "test", "flags": [],
                      "expected_source_functions": []},
        }]}
        self.file.with_name("manifest-part02.json").write_bytes(encoded(manifest))
        return ingest_fixture("features-control", repository=self.root, config=config)

    def example(self, *, ranges=True, duplicate=False, partial=False):
        data = patched_bytes((0, b"\x90\x90\xc3"))
        ev = self.ingest(data)
        rows = [function([(0, 3)]), block(0, region(0, 3)), edge(0, "return", site=2)]
        steps = [("NOP", 1), ("nop", 1)] + ([] if partial else [("ret", 1)])
        observed = [selected("first", 0, b"\x90\x90\xc3", steps)] if ranges else []
        if duplicate:
            observed.append(selected("other", 0, b"\x90\x90\xc3", steps))
        return ev, analysis(ev, data, observed, rows)

    def result(self, ev, doc, config=CONFIG):
        return read_features(export_features(encoded(doc), ev, repository=self.root, config=config))

    def test_exact_histogram_and_complete_zero_call_and_edge_counts(self):
        ev, doc = self.example()
        row = self.result(ev, doc)["payload"]["functions"][0]
        self.assertEqual(row["instructions"]["histogram"], {"nop": 2, "ret": 1})
        self.assertEqual(row["instructions"]["count"], 3)
        self.assertEqual(row["status"], "COMPLETE")
        self.assertEqual((row["cfg"]["nodes"], row["cfg"]["edges"], row["calls"]["direct"]), (1, 0, 0))

    def test_unknown_instruction_and_empty_missing_call_collections(self):
        ev, doc = self.example(ranges=False)
        row = self.result(ev, doc)["payload"]["functions"][0]
        self.assertEqual(row["instructions"]["status"], "UNKNOWN")
        self.assertIsNone(row["instructions"]["count"])
        self.assertIsNone(row["instructions"]["histogram"])
        self.assertIsNone(row["calls"]["direct"])
        ev, doc = self.example()
        self.assertEqual(self.result(ev, doc)["payload"]["functions"][0]["calls"]["direct"], 0)
        del doc["calls"]
        del doc["xrefs"]
        self.assertIsNone(self.result(ev, doc)["payload"]["functions"][0]["calls"]["direct"])

    def test_partial_decode_retains_only_observed_counts(self):
        ev, doc = self.example(partial=True)
        row = self.result(ev, doc)["payload"]["functions"][0]
        self.assertEqual((row["instructions"]["status"], row["instructions"]["count"]), ("PARTIAL", 2))
        self.assertIn("TRUNCATED_DECODE", row["instructions"]["limitations"])

    def test_exact_duplicate_decodes_do_not_inflate_histogram(self):
        ev, doc = self.example(duplicate=True)
        result = self.result(ev, doc)["payload"]["functions"][0]["instructions"]
        self.assertEqual(result["histogram"], {"nop": 2, "ret": 1})
        self.assertEqual(result["range_ids"], ["first", "other"])

    def test_discontiguous_observed_body_is_preserved(self):
        data = patched_bytes((0, b"\x90\x90"), (8, b"\x90\xc3"))
        ev = self.ingest(data)
        rows = [function([(0, 2), (8, 2)]), block(0), edge(0, "branch", 8), block(8), edge(8, "return", site=9)]
        a = selected("one", 0, b"\x90\x90", [("nop", 1), ("nop", 1)])
        b = selected("two", 8, b"\x90\xc3", [("nop", 1), ("ret", 1)])
        result = self.result(ev, analysis(ev, data, [a, b], rows))["payload"]["functions"][0]
        self.assertEqual([row["size_bytes"] for row in result["body_ranges"]], [2, 2])
        self.assertEqual(result["instructions"]["histogram"], {"nop": 3, "ret": 1})
        self.assertEqual(result["cfg"]["edges"], 1)

    def test_indirect_and_unresolved_counts_stay_separate(self):
        first, second = direct(0, 16), b"\xff\xd0"
        data = patched_bytes((0, first + second))
        ev = self.ingest(data)
        from test_call_graph import function as candidate
        rows = [candidate(0, 7), candidate(16, 2), block(0, region(0, 7)),
                ref(0, first, loc(16)), ref(5, second, None, ref_type=None) | {"flow": "COMPUTED_CALL"},
                block(16, owner=16)]
        doc = analysis(ev, data, [], rows)
        call = self.result(ev, doc)["payload"]["functions"][0]["calls"]
        self.assertEqual((call["direct"], call["indirect"], call["unresolved"]), (1, 1, 1))

    def test_invalid_instruction_address_bytes_and_owner_evidence(self):
        ev, doc = self.example()
        for key, value in (("address", address("file_offset", 0x80)), ("bytes_hex", "cc"),
                           ("address", address(SPACE, 0xFFFF)), ("mnemonic", "int3")):
            changed = copy.deepcopy(doc)
            dis = changed["extensions"]["binarylab.disassembly"]
            dis["ranges"][0]["instructions"][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(FeatureExportError):
                self.result(ev, changed)

    def test_invalid_core_and_extension_reference_rejected(self):
        ev, doc = self.example()
        for collection, field, value in (("cfgs", "function_id", "unavailable"), ("functions", "id", "unavailable")):
            changed = copy.deepcopy(doc)
            changed[collection][0][field] = value
            with self.subTest(collection=collection), self.assertRaises(FeatureExportError):
                self.result(ev, changed)
        graph = doc["extensions"]["binarylab.cfg"]["graphs"][0]
        graph["metrics"]["unique_internal_edges"] = 1
        with self.assertRaises(FeatureExportError):
            self.result(ev, doc)

    def test_canonical_output_and_binary_scoped_identity(self):
        ev, doc = self.example(duplicate=True)
        original = self.result(ev, doc)
        doc["engines"].reverse()
        doc["extensions"]["binarylab.disassembly"]["ranges"].reverse()
        for selected_range in doc["extensions"]["binarylab.disassembly"]["ranges"]:
            selected_range["instructions"].reverse()
        self.assertEqual(self.result(ev, doc), original)
        doc["functions"][0]["name"] = "renamed"
        doc["extensions"]["binarylab.ghidra"]["function_details"][0]["name"] = "renamed"
        doc["extensions"]["binarylab.call_graph"]["nodes"][0]["name"] = "renamed"
        key = self.result(ev, doc)["payload"]["functions"][0]["id"]
        self.assertEqual(key, original["payload"]["functions"][0]["id"])
        self.assertNotEqual(key, call_graph._identity("function", "sha256:" + "d"*64,
                                                    original["payload"]["functions"][0]["entry"]))
        self.assertNotEqual(key, call_graph._identity("function", ev.binary_id, address("pe_rva", 0x80)))

    def test_source_run_hash_and_config_must_match(self):
        ev, doc = self.example()
        for key, value in (("run_id", str(uuid4())), ("binary_id", "sha256:" + "0"*64),
                           ("config_sha256", "f"*64)):
            with self.subTest(key=key), self.assertRaises(FeatureExportError):
                self.result(ev, doc | {key: value})
        tampered = CONFIG | {"limits": CONFIG["limits"] | {"instructions": 1}}
        self.assertNotEqual(config_sha256(tampered), ev.config_sha256)
        with self.assertRaises(FeatureExportError):
            self.result(ev, doc, tampered)

    def test_source_limit_preserves_no_truncated_output(self):
        ev, doc = self.example()
        limited = CONFIG | {"limits": CONFIG["limits"] | {"report_bytes": 10}}
        with self.assertRaisesRegex(FeatureExportError, "FUNCTION_FEATURE_BYTE_LIMIT"):
            self.result(ev, doc, limited)

    def test_consumer_rejects_mismatched_histogram_and_cumulative_limits(self):
        ev, doc = self.example()
        feature = self.result(ev, doc)
        for key, value in (("instructions", 2), ("blocks", 0), ("functions", 0), ("report_bytes", 16)):
            changed = copy.deepcopy(feature)
            changed["payload"]["analysis"]["limits"][key] = value
            changed["payload_sha256"] = payload_sha256(changed["payload"])
            with self.subTest(key=key), self.assertRaises(FeatureExportError):
                read_features(encoded(changed))
        item = feature["payload"]["functions"][0]
        item["instructions"]["histogram"] = {"nop": 1}
        feature["payload_sha256"] = payload_sha256(feature["payload"])
        with self.assertRaises(FeatureExportError):
            read_diffing_input(encoded(feature))

    def test_reader_rejects_partial_coverage_labelled_complete(self):
        ev, doc = self.example(partial=True)
        result = self.result(ev, doc)
        row = result["payload"]["functions"][0]
        row["instructions"]["status"] = "COMPLETE"
        row["instructions"]["limitations"] = []
        row["limitations"] = row["calls"]["limitations"]
        result["payload_sha256"] = payload_sha256(result["payload"])
        with self.assertRaises(FeatureExportError):
            read_diffing_input(encoded(result))

    def test_reader_rejects_forged_legacy_identity_and_non_executable_body(self):
        ev, doc = self.example()
        original = self.result(ev, doc)
        result = copy.deepcopy(original)
        result["payload"]["functions"][0]["previous_binary_scoped_id"] = "function-" + "a" * 64
        result["payload_sha256"] = payload_sha256(result["payload"])
        with self.assertRaises(FeatureExportError):
            read_diffing_input(encoded(result))
        for mapping in original["payload"]["forensics"]["mappings"]:
            mapping["flags"] &= ~1
            mapping["executable"] = False
        original["payload_sha256"] = payload_sha256(original["payload"])
        with self.assertRaises(FeatureExportError):
            read_forensics_input(encoded(original))

    def test_complete_instruction_scope_with_unreconciled_call_is_unknown(self):
        call_bytes = direct(0, 5)
        data = patched_bytes((0, call_bytes + b"\xc3"))
        ev = self.ingest(data)
        rows = [function([(0, 6)]), block(0, region(0, 6)), edge(0, "return", site=5)]
        ranges = [selected("caller", 0, call_bytes + b"\xc3", [("call", 5), ("ret", 1)])]
        row = self.result(ev, analysis(ev, data, ranges, rows))["payload"]["functions"][0]
        self.assertEqual(row["instructions"]["status"], "COMPLETE")
        self.assertIsNone(row["calls"]["direct"])
        self.assertIn("CALL_SITE_COVERAGE_MISMATCH", row["calls"]["limitations"])

    def test_out_of_block_cfg_entry_is_rejected(self):
        ev, doc = self.example()
        graph = doc["extensions"]["binarylab.cfg"]["graphs"][0]
        graph["blocks"][0]["program_entries"].append(loc(48))
        with self.assertRaises(FeatureExportError):
            self.result(ev, doc)


class FeatureConsumerTests(unittest.TestCase):
    @staticmethod
    def package(*, pe=False):
        binary_id = "sha256:" + "a"*64
        space = "pe_rva" if pe else SPACE
        payload = {
            "binary": {"id": binary_id, "format": "PE64" if pe else "ELF64", "architecture": "x86_64",
                       "isa": "x86:LE:64", "address_space": space, "size_bytes": 2048},
            "analysis": {"status": "PARTIAL", "configuration_sha256": "b"*64,
                         "engines": [{"name": "binarylab", "version": "1"}, {"name": "ghidra", "version": "12.2"},
                                     {"name": "lief", "version": "0.17.6"}], "limitations": [],
                         "graph_engine": {"name": "networkx", "version": "3.7"},
                         "limits": {"functions": 5000, "blocks": 20000, "edges": 50000,
                                    "instructions": 100000, "report_bytes": 33554432}},
            "functions": [],
            "forensics": {"module_id": binary_id, "address_space": space, "build_id": None, "runtime_mapping": None,
                          "limitations": ["BUILD_ID_NOT_OBSERVED"],
                          "source": {"engine": "binarylab", "version": "1",
                                     "definition": "independent-static-file-mapping-v1"},
                          "sections": [], "segments": [], "mappings": []},
        }
        return {"schema_version": "1.0.0", "run": {"id": str(uuid4())},
                "payload": payload, "payload_sha256": payload_sha256(payload)}

    def test_minor_and_patch_compatibility_and_future_major_rejection(self):
        doc = self.package()
        doc["extensions"] = {"future.optional": "advisory"}
        for version in ("1.0.1", "1.12.0"):
            doc["schema_version"] = version
            self.assertEqual(read_diffing_input(encoded(doc))["schema_version"], version)
            self.assertEqual(read_forensics_input(encoded(doc))["module"]["build_id"], None)
        doc["schema_version"] = "2.0.0"
        with self.assertRaises(FeatureExportError):
            read_diffing_input(encoded(doc))

    def test_pe_mapping_remains_distinct_from_file_offset_and_runtime(self):
        doc = self.package(pe=True)
        module = doc["payload"]["forensics"]
        mapping = {"id": "pe-section-1", "file_span": span("file_offset", 0x200, 16),
                   "virtual_span": span("pe_rva", 0x1000, 16)}
        module["sections"] = [mapping | {"name": ".text",
                                       "provenance": {"engine": "lief", "stage": "pe-metadata",
                                                      "confidence": "observed"}}]
        module["mappings"] = [mapping | {"flags": 0x20000000, "executable": True}]
        doc["payload_sha256"] = payload_sha256(doc["payload"])
        result = read_forensics_input(encoded(doc))
        self.assertIsNone(result["module"]["runtime_mapping"])
        self.assertEqual(result["module"]["mappings"][0]["virtual_span"]["start"]["space"], "pe_rva")
        module["mappings"][0]["virtual_span"] = span("elf_link_va", 0x1000, 16)
        doc["payload_sha256"] = payload_sha256(doc["payload"])
        with self.assertRaises(FeatureExportError):
            read_forensics_input(encoded(doc))

    def test_reject_duplicate_keys_bad_digest_and_oversize(self):
        doc = self.package()
        for raw in (b'{"schema_version":"1.0.0","schema_version":"1.0.0"}',
                    encoded(doc | {"payload_sha256": "0"*64})):
            with self.assertRaises(FeatureExportError):
                read_features(raw)
        with self.assertRaisesRegex(FeatureExportError, "FUNCTION_FEATURE_BYTE_LIMIT"):
            read_features(encoded(doc), max_bytes=len(encoded(doc)) - 1)

    def test_run_identity_does_not_change_payload_digest(self):
        first = self.package()
        second = first | {"run": {"id": str(uuid4())}}
        self.assertNotEqual(encoded(first), encoded(second))
        self.assertEqual(read_features(encoded(first))["payload_sha256"], read_features(encoded(second))["payload_sha256"])

    def test_build_id_requires_bounded_complete_gnu_note(self):
        data = pack("<III", 4, 4, 3) + b"GNU\0\xaa\xbb\xcc\xdd"
        segment = SimpleNamespace(offset=0, file_size=len(data), type=4)
        self.assertEqual(_build_id(data, [segment]), ({"kind": "gnu", "value": "aabbccdd"}, None))
        self.assertEqual(_build_id(data, []), (None, "BUILD_ID_NOT_OBSERVED"))
        segment.file_size -= 1
        self.assertEqual(_build_id(data, [segment]), (None, "BUILD_ID_MALFORMED_NOTE"))
