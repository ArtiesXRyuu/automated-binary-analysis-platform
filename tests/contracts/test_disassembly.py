"""Bounded decode, format mapping and verified snapshot contracts."""

import hashlib
import json
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator
from test_elf_metadata import BASE, image
from test_pe_metadata import synthetic_image

from src.binarylab import disassembly as d
from src.binarylab.adapters import elf_layout, pe_layout
from src.binarylab.adapters._disassembly_worker import CAPSTONE_VERSION, decode_span
from src.binarylab.adapters._span import UINT64_MAX
from src.binarylab.adapters._transport import WorkerError
from src.binarylab.config import load_config
from src.binarylab.ingest import ingest_fixture

ROOT = Path(__file__).resolve().parents[2]
CODE = bytes.fromhex("b807000000c3")


def locked_capstone():
    try:
        return version("capstone") == CAPSTONE_VERSION
    except PackageNotFoundError:
        return False


def elf_fixture():
    data = image(named=True)
    layout = elf_layout.preflight(data, file_limit=len(data), section_limit=96)
    return layout, layout.mapping.segments[0]


def pe_fixture():
    raw = synthetic_image()
    return pe_layout.preflight(raw, file_limit=len(raw), section_limit=96)


class RangeTests(unittest.TestCase):
    def test_elf_requires_executable_section_and_consistent_offset(self):
        layout, _ = elf_fixture()
        section = replace(layout.sections[2], name=".text", type=1, flags=6,
                          va=BASE + 0x80, offset=0x80, size=16)
        layout = replace(layout, sections=layout.sections[:2] + (section,))
        symbol = d._Symbol("main", BASE + 0x80, 6, 2)
        self.assertEqual(d._validated_ranges(layout, "ELF64", [symbol])[0].offset, 0x80)
        for changed, reason in ((replace(section, flags=2), "NON_EXECUTABLE"),
                                (replace(section, offset=0x90), "UNVERIFIED_SECTION"),
                                (replace(section, type=8), "NON_EXECUTABLE")):
            with self.subTest(section=changed), self.assertRaisesRegex(d.DisassemblyError, reason):
                d._validated_ranges(replace(layout, sections=layout.sections[:2] + (changed,)), "ELF64", [symbol])

    def test_elf_rejects_unmapped_tails_nonexecute_load_and_overlap(self):
        layout, load = elf_fixture()
        size = layout.mapping.file_size
        symbol = d._Symbol("main", BASE + 0x80, 6, None)
        other = replace(load, va=BASE, offset=0)
        for segments, candidate, reason in (
            ((load,), replace(symbol, start=BASE + size), "UNMAPPED_RANGE"),
            ((replace(load, flags=4),), symbol, "NON_EXECUTABLE"),
            ((load, other), symbol, "UNMAPPED_RANGE"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(d.DisassemblyError, reason):
                checked = replace(layout, mapping=elf_layout.LoadMap(segments, size), sections=())
                d._validated_ranges(checked, "ELF64", [candidate])

    def test_pe_rejects_raw_padding_virtual_tail_and_nonexecute(self):
        layout = pe_fixture()
        section = layout.address_map.sections[0]
        symbol = d._Symbol("main", 0x1000, 6, None)
        self.assertEqual(d._validated_ranges(layout, "PE64", [symbol])[0].offset, 0x200)
        for changed, candidate, reason in (
            (section, replace(symbol, start=0x1180), "UNMAPPED_RANGE"),
            (replace(section, raw_size=0x100), replace(symbol, start=0x1100), "UNMAPPED_RANGE"),
            (replace(section, characteristics=0x40000040), symbol, "NON_EXECUTABLE"),
            (replace(section, virtual_size=0), symbol, "UNMAPPED_RANGE"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(d.DisassemblyError, reason):
                mapping = replace(layout.address_map, sections=(changed,))
                d._validated_ranges(replace(layout, address_map=mapping), "PE64", [candidate])

    def test_invalid_byte_count_address_and_overlapping_requests(self):
        layout = pe_fixture()
        symbol = d._Symbol("main", 0x1000, 6, None)
        for candidate, reason in ((replace(symbol, start=UINT64_MAX), "INVALID_RANGE"),
                                  (replace(symbol, size=0), "INVALID_RANGE"),
                                  (replace(symbol, size=4097), "RANGE_BYTE_LIMIT")):
            with self.subTest(reason=reason), self.assertRaisesRegex(d.DisassemblyError, reason):
                d._validated_ranges(layout, "PE64", [candidate])
        overlap = replace(symbol, name="alias", start=0x1003)
        with self.assertRaisesRegex(d.DisassemblyError, "OVERLAPPING_RANGES"):
            d._validated_ranges(layout, "PE64", [symbol, overlap])

    def test_symbol_identity_requires_manifest_authorization_and_observed_boundary(self):
        self.assertEqual(d._selected_names(("main",), ("symbol-main",)), ("main",))
        for ids in (("symbol-other",), ("0x1000",), ("symbol-main",) * 2):
            with self.subTest(ids=ids), self.assertRaisesRegex(d.DisassemblyError, "INVALID_RANGE_ID"):
                d._selected_names(("main",), ids)
        text = ("1: 00001000 0 FUNC GLOBAL DEFAULT 2 main\n"
                "2: 00001001 7 OBJECT GLOBAL DEFAULT 2 object\n"
                "3: 00001020 5 FUNC GLOBAL DEFAULT 2 alias\n"
                "4: 00001024 5 FUNC GLOBAL DEFAULT 2 alias\n"
                "5: 00001030 6 FUNC LOCAL DEFAULT 2 known\n")
        self.assertEqual(d._read_symbols(text, {"main", "object", "alias", "known"}),
                         {"known": d._Symbol("known", 0x1030, 6, 2)})

    def test_decoder_response_must_be_contiguous_and_bounded(self):
        ranges = d._validated_ranges(pe_fixture(), "PE64", [d._Symbol("main", 0x1000, 6, None)])
        malformed = (b'{"result":[]}', b'[[[4097,5,"mov","eax, 7","b807000000"]]]',
                     b'[[[4096,16,"mov","eax, 7","b807000000"]]]',
                     b'[[[4096,1,"bad\\u001b","","b8"]]]', b"[]")
        for raw in malformed:
            with self.subTest(raw=raw), self.assertRaisesRegex(d.DisassemblyError, "INVALID_WORKER_RESPONSE"):
                d._render_ranges(raw, ranges, 10, "self_authored", [CODE])
        two = b'[[[4096,5,"mov","eax, 7","b807000000"],[4101,1,"ret","","c3"]]]'
        with self.assertRaisesRegex(d.DisassemblyError, "INVALID_WORKER_RESPONSE"):
            d._render_ranges(two, ranges, 1, "self_authored", [CODE])

    def test_worker_response_must_match_snapshot_instruction_bytes(self):
        ranges = d._validated_ranges(pe_fixture(), "PE64", [d._Symbol("main", 0x1000, 6, None)])
        forged = b'[[[4096,5,"mov","eax, 8","b808000000"],[4101,1,"ret","","c3"]]]'
        with self.assertRaisesRegex(d.DisassemblyError, "INVALID_WORKER_RESPONSE"):
            d._render_ranges(forged, ranges, 256, "self_authored", [CODE])


@unittest.skipUnless(locked_capstone(), "locked Capstone required")
class CapstoneTests(unittest.TestCase):
    def test_booklet_mov_ret(self):
        rows = decode_span(CODE, 0x1000)
        self.assertEqual(rows, [(0x1000, 5, "mov", "eax, 7"), (0x1005, 1, "ret", "")])
        self.assertEqual(sum(row[1] for row in rows), 6)
        ranges = d._validated_ranges(pe_fixture(), "PE64", [d._Symbol("main", 0x1000, len(CODE), None)])
        verified = [(*rows[0], CODE[:5].hex()), (*rows[1], CODE[5:].hex())]
        report, = d._render_ranges(json.dumps([verified]).encode(), ranges, 256, "self_authored", [CODE])
        self.assertEqual((report["instruction_count"], report["decoded_bytes"], report["partial"]), (2, 6, False))

    def test_actual_truncated_prefix_maps_to_controlled_partial(self):
        layout = pe_fixture()
        code = CODE[:5] + b"\x0f"
        rows = decode_span(code, 0x1000)
        ranges = d._validated_ranges(layout, "PE64", [d._Symbol("main", 0x1000, len(code), None)])
        self.assertEqual(rows, [(0x1000, 5, "mov", "eax, 7")])
        verified = [(*rows[0], code[:5].hex())]
        result, = d._render_ranges(json.dumps([verified]).encode(), ranges, 1000, "self_authored", [code])
        self.assertTrue(result["partial"])
        self.assertEqual((result["decoded_bytes"], result["reason"], result["first_undecoded"]["value"]),
                         (5, "UNDECODABLE_OR_TRUNCATED", "0x1005"))

    def test_actual_decoder_limits_and_unsigned_boundaries(self):
        for data, start, limit in ((b"", 0x1000, 1), (b"\x90" * 4097, 0x1000, 1),
                                   (b"\x90", UINT64_MAX, 1), (CODE, 0x1000, 0), (CODE, 0x1000, 257)):
            with self.subTest(size=len(data), start=start, limit=limit), self.assertRaises(ValueError):
                decode_span(data, start, limit)
        rows = decode_span(b"\x90" * 4096, 0x1000)
        self.assertEqual((len(rows), rows[-1][0]), (256, 0x10FF))


@unittest.skipUnless(sys.platform == "linux" and locked_capstone(), "Linux and locked Capstone required")
class WorkerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = load_config(ROOT / "configs/default.toml")
        for name in ("fixtures/manifest.schema.json", "schemas/analysis-v1.json"):
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / name, path)
        self.target = self.root / "workspace/fixtures/part07-shape.bin"
        self.target.parent.mkdir(parents=True)

    def approve(self, data: bytes, fmt: str):
        self.target.write_bytes(data)
        (self.target.parent / "manifest-part02.json").write_text(json.dumps({
            "schema_version": "1.0.0", "fixtures": [{
                "id": "part07-shape", "path": "workspace/fixtures/part07-shape.bin",
                "expected_size": len(data), "expected_sha256": hashlib.sha256(data).hexdigest(),
                "format": fmt, "architecture": "x86_64", "platform": "windows" if fmt == "PE64" else "linux",
                "authorization": {"kind": "self_authored", "reference": "Controlled synthetic shape"},
                "source": {"path": "fixtures/src/shape.c", "sha256": "a" * 64},
                "build": {"compiler": "synthetic", "compiler_version": "test",
                          "flags": [], "expected_source_functions": ["main", "helper"]},
            }],
        }), encoding="utf-8")
        return ingest_fixture("part07-shape", repository=self.root, config=self.config)

    def synthetic_pe(self, code: bytes, symbols: list[d._Symbol]):
        data = synthetic_image()
        data[0x200:0x200 + len(code)] = code
        evidence = self.approve(bytes(data), "PE64")
        layout = pe_layout.preflight(data, file_limit=len(data), section_limit=96)
        return evidence, d._validated_ranges(layout, "PE64", symbols)

    def test_actual_pe_worker_and_global_budget_across_ranges(self):
        evidence, ranges = self.synthetic_pe(CODE * 2, [
            d._Symbol("main", 0x1000, 6, None), d._Symbol("helper", 0x1006, 6, None),
        ])
        with open(evidence.snapshot_path, "rb") as stream:
            reports = d._decode(stream.fileno(), evidence, ranges,
                                self.config["limits"] | {"instructions": 3}, "self_authored")
        self.assertEqual([row["instruction_count"] for row in reports], [2, 1])
        self.assertEqual([row["reason"] for row in reports], [None, "GLOBAL_INSTRUCTION_LIMIT"])
        self.assertEqual(reports[0]["origin"], "verified-pe-boundary")
        self.assertEqual(reports[0]["file_offset"], {"space": "file_offset", "value": "0x200"})
        self.assertEqual([r["range_id"] for r in reports[0]["instructions"]], ["symbol-main"] * 2)

    def test_actual_range_budget_reports_partial_with_global_budget_available(self):
        evidence, ranges = self.synthetic_pe(b"\x90" * 257, [d._Symbol("main", 0x1000, 257, None)])
        with evidence.snapshot_path.open("rb") as stream:
            report, = d._decode(stream.fileno(), evidence, ranges, self.config["limits"], "self_authored")
        self.assertEqual((report["instruction_count"], report["reason"]), (256, "RANGE_INSTRUCTION_LIMIT"))

    def test_exact_budget_completes_first_range_and_skips_second(self):
        evidence, ranges = self.synthetic_pe(CODE * 2, [
            d._Symbol("main", 0x1000, 6, None), d._Symbol("helper", 0x1006, 6, None),
        ])
        with evidence.snapshot_path.open("rb") as stream:
            first, second = d._decode(stream.fileno(), evidence, ranges,
                                      self.config["limits"] | {"instructions": 2}, "self_authored")
        self.assertEqual((first["status"], first["instruction_count"], first["reason"]), ("COMPLETE", 2, None))
        self.assertEqual((second["decoded_bytes"], second["reason"], second["first_undecoded"]["value"]),
                         (0, "GLOBAL_INSTRUCTION_LIMIT", "0x1006"))
        with (
            evidence.snapshot_path.open("rb") as stream,
            patch.object(d, "run_worker", side_effect=AssertionError("zero budget must not start worker")),
        ):
            results = d._decode(stream.fileno(), evidence, ranges,
                                self.config["limits"] | {"instructions": 0}, "self_authored")
        self.assertEqual([r["instruction_count"] for r in results], [0, 0])

    def test_worker_applies_linux_resource_limits_before_loading_engine(self):
        evidence, ranges = self.synthetic_pe(CODE, [d._Symbol("main", 0x1000, 6, None)])
        probe = self.root / "limit_probe.py"
        probe.write_text(
            "import importlib.util, json, resource\n"
            f"spec = importlib.util.spec_from_file_location('worker', {str(d._WORKER)!r})\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(module)\n"
            "def inspect_limits():\n"
            "    keys = ('RLIMIT_AS', 'RLIMIT_CPU', 'RLIMIT_CORE', 'RLIMIT_FSIZE')\n"
            "    print(json.dumps({key: resource.getrlimit(getattr(resource, key))[0] for key in keys}))\n"
            "    raise SystemExit(0)\n"
            "module._decoder = inspect_limits\n"
            "raise SystemExit(module.main())\n", encoding="utf-8",
        )
        r, = ranges
        payload = json.dumps([(r.offset, r.symbol.start, r.symbol.size)])
        with evidence.snapshot_path.open("rb") as stream:
            raw = d.run_worker(probe, stream.fileno(), evidence.binary_id[7:], evidence.size_bytes, 1, 1,
                               {"job_seconds": 2, "report_bytes": 1024}, extra_args=(payload,))
        limits = json.loads(raw)
        self.assertTrue(0 < limits["RLIMIT_AS"] <= 512 * 1024 * 1024)
        self.assertEqual((limits["RLIMIT_CPU"], limits["RLIMIT_CORE"], limits["RLIMIT_FSIZE"]), (2, 0, 0))

    def test_worker_times_out_and_reaps_child(self):
        evidence, ranges = self.synthetic_pe(CODE, [d._Symbol("main", 0x1000, 6, None)])
        probe = self.root / "sleep_worker.py"
        probe.write_text("import time\ntime.sleep(10)\n", encoding="utf-8")
        processes = []
        popen = subprocess.Popen

        def capture(*args, **kwargs):
            child = popen(*args, **kwargs)
            processes.append(child)
            return child

        with (
            patch.object(d, "_WORKER", probe),
            patch.object(subprocess, "Popen", side_effect=capture),
            evidence.snapshot_path.open("rb") as stream,
            self.assertRaisesRegex(WorkerError, "WORKER_TIMEOUT"),
        ):
            d._decode(stream.fileno(), evidence, ranges, self.config["limits"] | {"job_seconds": 1}, "self_authored")
        self.assertEqual(processes[0].poll(), -signal.SIGKILL)
        self.assertTrue(processes[0].stdout.closed)

    def test_worker_rejects_wrong_snapshot_digest(self):
        evidence, ranges = self.synthetic_pe(CODE, [d._Symbol("main", 0x1000, 6, None)])
        with (
            evidence.snapshot_path.open("rb") as stream,
            self.assertRaisesRegex(WorkerError, "SNAPSHOT_INTEGRITY_MISMATCH"),
        ):
            d._decode(stream.fileno(), replace(evidence, binary_id="sha256:" + "0" * 64),
                      ranges, self.config["limits"], "self_authored")

    def test_worker_failure_and_output_cap_are_controlled(self):
        evidence, ranges = self.synthetic_pe(CODE, [d._Symbol("main", 0x1000, 6, None)])
        probe = self.root / "output_worker.py"
        for source, code in (("raise SystemExit(97)", "WORKER_CRASH"),
                             ("print('x' * 1500)", "WORKER_OUTPUT_LIMIT")):
            probe.write_text(source, encoding="utf-8")
            with (
                self.subTest(code=code), patch.object(d, "_WORKER", probe),
                evidence.snapshot_path.open("rb") as stream, self.assertRaisesRegex(WorkerError, code),
            ):
                d._decode(stream.fileno(), evidence, ranges,
                          self.config["limits"] | {"report_bytes": 1024}, "self_authored")

    def test_full_pipeline_unknown_and_valid_evidence_for_symbol_free_input(self):
        evidence = self.approve(bytes(image(named=True)), "ELF64")
        report = d.analyze_snapshot(evidence, ("symbol-main",), repository=self.root, config=self.config)
        schema = json.loads((ROOT / "schemas/analysis-v1.json").read_text(encoding="utf-8"))
        Draft202012Validator(schema).validate(report)
        self.assertEqual((report["run_id"], report["binary_id"], report["status"]),
                         (evidence.run_id, evidence.binary_id, "PARTIAL"))
        result = report["extensions"]["binarylab.disassembly"]
        self.assertEqual((result["status"], result["unavailable_ranges"]), ("UNKNOWN", ["symbol-main"]))
        self.assertNotIn("functions", report)
        self.assertIn("binarylab.static_features", report["extensions"])

    def test_full_pipeline_checks_snapshot_inode_after_worker_phase(self):
        raw = bytes(image(named=True))
        evidence = self.approve(raw, "ELF64")

        def replace_snapshot(*_args):
            replacement = evidence.snapshot_path.with_suffix(".new")
            replacement.write_bytes(raw)
            replacement.chmod(0o400)
            replacement.replace(evidence.snapshot_path)
            return []

        with (
            patch.object(d, "_decode", side_effect=replace_snapshot),
            self.assertRaisesRegex(d.DisassemblyError, "SNAPSHOT_INTEGRITY_MISMATCH"),
        ):
            d.analyze_snapshot(evidence, repository=self.root, config=self.config)
