"""Static feature contracts on inert structures and manifest-approved fixtures."""

import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from jsonschema import Draft202012Validator
from test_elf_metadata import image, locked_lief
from test_pe_metadata import OPTIONAL, synthetic_image

from scripts import verify_elf_metadata
from scripts.verify_static_features import read_symbols
from src.binarylab import features
from src.binarylab.adapters import _feature_worker as worker
from src.binarylab.adapters import elf
from src.binarylab.adapters._transport import WorkerError
from src.binarylab.config import load_config
from src.binarylab.ingest import ingest_fixture

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = "part06-inert"
EXTENSION = "binarylab.static_features"


def pe_tables():
    """Add inert import and export tables to the Part 04 header structure."""
    data = synthetic_image()
    struct.pack_into("<IIII", data, OPTIONAL + 112, 0x1020, 0x90, 0x10B0, 40)
    struct.pack_into("<IIHHIIIIIII", data, 0x220, 0, 0, 0, 0, 0x1050, 10, 3, 2, 0x1060, 0x1070, 0x1078)
    struct.pack_into("<III", data, 0x260, 0x1000, 0x1008, 0x1080)
    struct.pack_into("<IIHH", data, 0x270, 0x1090, 0x109C, 0, 2)
    data[0x250:0x259] = b"shape.dll"
    data[0x280:0x28B] = b"demo.Target"
    # Assign fixed-width slices so the bytes after the names stay at their on-disk offsets.
    data[0x290:0x29C] = b"Named\0".ljust(12, b"\0")
    data[0x29C:0x2A6] = b"Forwarded\0"
    struct.pack_into("<IIIII", data, 0x2B0, 0x10E0, 0, 0, 0x1140, 0x1100)
    for offset in (0x2E0, 0x300):
        struct.pack_into("<QQQ", data, offset, 0x1120, 0x800000000000000B, 0)
    data[0x322:0x328] = b"Accept"
    data[0x340:0x348] = b"Demo.dll"
    data[0x350:0x361] = b"BINARYLAB_DEMO_V1"
    return data


class FeatureUnitTests(unittest.TestCase):
    def test_entropy_empty_constant_uniform_and_mixed(self):
        self.assertIsNone(features.entropy(b""))
        self.assertEqual(features.entropy(b"A" * 400), 0.0)
        self.assertAlmostEqual(features.entropy(bytes(range(256))), 8.0)
        self.assertAlmostEqual(features.entropy(b"AAAB"), 0.8112781244591328)

    def test_markers_exact_adjacent_case_and_boundary(self):
        first, second = features.MARKERS
        data = b"a" * 65530 + first * 2 + b" " + second * 2 + first[:-1] + second.lower()
        self.assertEqual(features.marker_counts(data), {"BINARYLAB_DEMO_V1": 2, "SCORE_FIXTURE": 2})
        self.assertEqual(features.marker_counts(b""), {"BINARYLAB_DEMO_V1": 0, "SCORE_FIXTURE": 0})

    def test_safe_name_encoding_and_literal_escape_collisions(self):
        self.assertEqual(worker.safe_name(b"\xff"), [None, "invalid_encoding"])
        self.assertEqual(worker.safe_name("\ud800"), [None, "invalid_encoding"])
        self.assertEqual(worker.safe_name("x" * 257), [None, "overlong"])
        self.assertEqual(worker.safe_name(""), [None, "missing"])
        raw = "\0\n\t\x1b[31m\x7f\u202e"
        self.assertEqual(worker.safe_name(raw), [r"\x00\n\t\x1b[31m\x7f\u202e", "escaped"])
        self.assertNotEqual(worker.safe_name("\x1b")[0], worker.safe_name(r"\x1b")[0])

    def test_deterministic_deduplication_missing_names_and_ordinals(self):
        dll = worker.safe_name("Demo.dll")
        named = worker._row("import", library=dll, symbol=worker.safe_name("Accept"))
        missing = worker._row("import", library=dll, symbol=worker.safe_name(""))
        ordinal = worker._row("import", library=dll, ordinal=7)
        other_case = worker._row("library", library=worker.safe_name("demo.dll"))
        rows = [named, missing, ordinal, other_case, missing, named, worker._row("library", library=dll)]
        core, records = features._dependencies(rows)
        self.assertEqual((core, records), features._dependencies(list(reversed(rows))))
        self.assertEqual(6, len(core))
        self.assertEqual(1, sum(r["ordinal"] == 7 for r in records))
        self.assertEqual(2, sum(r["symbol"] == [None, "missing"] for r in records))
        self.assertEqual({r["library"] for r in core if r["kind"] == "library"}, {"Demo.dll", "demo.dll"})

    def test_distinct_symbol_positions_survive_duplicate_display(self):
        first = worker._row("import", library=worker.safe_name("Demo.dll"),
                            symbol=worker.safe_name("Accept"), source_index=0)
        second = first | {"source_index": 1}
        core, details = features._dependencies([second, first, first])
        self.assertEqual([r["symbol"] for r in core], ["Accept", "Accept"])
        self.assertEqual([r["source_index"] for r in details], [0, 1])

    def test_worker_rejects_noncanonical_display_names(self):
        for pair in ([r"\x1b", "named"], [r"\x41", "escaped"], [r"\U00110000", "escaped"]):
            raw = json.dumps({"examined": 1, "limited": False, "elf_symbol_count": None,
                              "rows": [worker._row("library", library=pair)]}).encode()
            with self.subTest(pair=pair), self.assertRaisesRegex(features.FeatureError, "INVALID_WORKER_RESPONSE"):
                features._observation(raw, worker.PE_FORMAT)

    def test_worker_response_rejects_oversized_and_unsafe_data(self):
        invalid = (b'{"examined":1,"examined":2}', b"null", b'{"examined":2049,"limited":true,"rows":[]}',
                   b'{"examined":1,"limited":true,"rows":[]}')
        for raw in invalid:
            with self.subTest(raw=raw), self.assertRaisesRegex(features.FeatureError, "INVALID_WORKER_RESPONSE"):
                features._observation(raw, worker.PE_FORMAT)
        result = {"examined": 1, "limited": False, "elf_symbol_count": None,
                  "rows": [worker._row("library", library=["raw\x1b", "named"])]}
        with self.assertRaisesRegex(features.FeatureError, "INVALID_WORKER_RESPONSE"):
            features._observation(json.dumps(result).encode(), worker.PE_FORMAT)

    def test_bounded_section_sampling_and_uninitialized_pe_span(self):
        meta = {"format": "PE64", "sections": [
            {"id": sid, "file_span": {"start": {"space": "file_offset", "value": "0x0"}, "size_bytes": 8}}
            for sid in ("pe-section-1", "pe-section-2", "pe-section-3")
        ], "extensions": {"binarylab.pe": {"sections": [
            {"id": "pe-section-1", "raw_size": 8, "characteristics": 0x40000040},
            {"id": "pe-section-2", "raw_size": 8, "characteristics": 0x40000040},
            {"id": "pe-section-3", "raw_size": 8, "characteristics": 0xC0000080},
        ]}}}
        entropies = [(f["value"], f["status"], d["sample_bytes"], d["reason"])
                     for f, d in features._section_features(b"A" * 8, meta) if f["name"] == "section-entropy"]
        self.assertEqual(entropies, [(0.0, "COMPLETE", 8, None), (None, "UNKNOWN", 0, "sample_budget"),
                                     (None, "UNKNOWN", 0, "uninitialized_section")])

    def test_elf_symbol_rules_and_no_library_inference(self):
        def symbol(name, index, *, binding="GLOBAL", visibility="DEFAULT", kind="FUNC"):
            return SimpleNamespace(name=name, shndx=index, has_version=False,
                                   binding=SimpleNamespace(name=binding),
                                   visibility=SimpleNamespace(name=visibility),
                                   type=SimpleNamespace(name=kind))

        binary = SimpleNamespace(dynamic_entries=[], dynamic_symbols=[
            symbol("", 0, binding="LOCAL"), symbol("Imported", 0, binding="WEAK"),
            symbol("Visible", 2, visibility="PROTECTED"), symbol("Hidden", 2, visibility="HIDDEN"),
            symbol("Local", 2, binding="LOCAL"), symbol("File", 2, kind="FILE"),
        ])
        rows = [row for row in worker._elf_rows(binary, SimpleNamespace(NEEDED=1)) if row is not None]
        deps, _ = features._dependencies(rows)
        self.assertCountEqual([(row["kind"], row["symbol"], row["library"]) for row in deps],
                              [("import", "Imported", None), ("export", "Visible", None)])

    def test_elf_dynamic_symbol_count_mismatch_limits_coverage(self):
        doc = {"format": "ELF64", "extensions": {"binarylab.elf": {
            "sectionless": False, "sections": [{"kind": "SHT_DYNSYM", "entry_size": 24, "size_bytes": 96}],
        }}}
        self.assertEqual(features._coverage(doc, Counter(), False, 4)["export"], "COMPLETE")
        self.assertEqual(features._coverage(doc, Counter({"import": 1}), False, 2),
                         {"library": "COMPLETE", "import": "PARTIAL", "export": "UNKNOWN"})

    def test_reference_parser_keeps_symbol_after_empty_null_entry(self):
        output = ("  0: 0000 0 NOTYPE LOCAL DEFAULT UND \n"
                  "  1: 0000 0 FUNC GLOBAL DEFAULT UND Imported@VER_1 (2)\n"
                  "  2: 0010 8 FUNC WEAK PROTECTED 6 Exported@@VER_2\n")
        self.assertEqual(read_symbols(output), [
            ("export", "Exported", "VER_2", "WEAK", "PROTECTED", "FUNC"),
            ("import", "Imported", "VER_1", "GLOBAL", "DEFAULT", "FUNC"),
        ])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux subprocess verification")
    def test_reference_output_limit_covers_stdout_and_stderr(self):
        command = (sys.executable, "-c", "import sys; print('x' * 15); print('y' * 15, file=sys.stderr)")
        with patch.object(verify_elf_metadata, "MAX_OUTPUT_BYTES", 32):
            out, err, code = verify_elf_metadata.run(command)
        self.assertEqual((out, err, code), ("x" * 15 + "\n", "y" * 15 + "\n", 0))
        with (
            patch.object(verify_elf_metadata, "MAX_OUTPUT_BYTES", 31),
            self.assertRaisesRegex(ValueError, "REFERENCE_WORKER_OUTPUT_LIMIT"),
        ):
            verify_elf_metadata.run(command)


@unittest.skipUnless(sys.platform == "linux" and locked_lief(), "Linux and locked LIEF required")
class WorkerIntegrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = load_config(ROOT / "configs/default.toml")
        for name in ("fixtures/manifest.schema.json", "schemas/analysis-v1.json"):
            schema = self.root / name
            schema.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / name, schema)

    def approve(self, data, fmt):
        target = self.root / "workspace/fixtures/shape.bin"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        (target.parent / "manifest-part02.json").write_text(json.dumps({
            "schema_version": "1.0.0", "fixtures": [{
                "id": FIXTURE, "path": "workspace/fixtures/shape.bin",
                "expected_size": len(data), "expected_sha256": hashlib.sha256(data).hexdigest(),
                "format": fmt, "architecture": "x86_64", "platform": "windows" if fmt == "PE64" else "linux",
                "authorization": {"kind": "self_authored", "reference": "inert Part 06 contract structure"},
                "source": {"path": "fixtures/src/shape.c", "sha256": "a" * 64},
                "build": {"compiler": "synthetic", "compiler_version": "test",
                          "flags": [], "expected_source_functions": []},
            }],
        }), encoding="utf-8")
        return ingest_fixture(FIXTURE, repository=self.root, config=self.config)

    def analyze(self, evidence):
        return features.analyze_snapshot(evidence, repository=self.root, config=self.config)

    def test_actual_synthetic_pe_imports_exports_and_forwarding(self):
        binary = pe_tables()
        result = self.analyze(self.approve(binary, "PE64"))
        static = result["extensions"][EXTENSION]
        self.assertEqual(static["observed_counts"], {"library": 1, "import": 2, "export": 3})
        self.assertEqual(static["coverage"]["delay_imports"], "NOT_OBSERVED")
        self.assertIn({"library": ["demo", "named"], "symbol": ["Target", "named"]},
                      [r["forward"] for r in static["records"]])
        records = [(r["kind"], r["symbol"], r["ordinal"]) for r in static["records"]]
        self.assertIn(("import", ["Accept", "named"], None), records)
        self.assertIn(("import", None, 11), records)
        self.assertIn(("export", None, 11), records)
        self.assertEqual(sorted(r["source_index"] for r in static["records"] if r["kind"] == "import"), [0, 1])
        self.assertEqual(static["marker_counts"]["BINARYLAB_DEMO_V1"], 1)
        detail = next(f for f in static["features"] if f["name"] == "section-entropy")
        self.assertEqual(detail["sample_bytes"], 512)
        self.assertEqual(detail["section_size"], 512)
        permission = next(f for f in result["features"] if f["name"] == "section-permissions")
        self.assertEqual(permission["value"], ["read", "execute"])

    def test_pe_delay_import_directory_is_explicitly_unsupported(self):
        data = pe_tables()
        struct.pack_into("<II", data, OPTIONAL + 112 + 13 * 8, 0x1160, 32)
        result = self.analyze(self.approve(data, "PE64"))
        self.assertEqual(result["extensions"][EXTENSION]["coverage"]["delay_imports"], "UNSUPPORTED")
        self.assertIn("PE_DELAY_IMPORTS_UNSUPPORTED", [item["code"] for item in result["limitations"]])

    def test_actual_pe_name_decoding_is_sanitized_and_coverage_is_partial(self):
        data = pe_tables()
        data[0x322:0x328] = b"A\xffcept"
        data[0x290:0x295] = b"Na\x1bed"
        result = self.analyze(self.approve(data, "PE64"))
        static = result["extensions"][EXTENSION]
        self.assertIn(r"Na\x1bed", [row["symbol"] for row in result["dependencies"] if row["kind"] == "export"])
        self.assertEqual(static["observed_counts"]["import"], 1)
        self.assertEqual(static["coverage"]["import"], "PARTIAL")
        self.assertIn("LIEF_ORIGINAL_NAME_BYTES_UNAVAILABLE", [item["code"] for item in result["limitations"]])

    def test_bounded_pe_parser_observation_records(self):
        result = worker._observe(bytes(pe_tables()), worker.PE_FORMAT, 2)
        self.assertTrue(result["limited"])
        self.assertEqual(result["examined"], 2)
        self.assertEqual([row["kind"] for row in result["rows"]], ["library", "import"])

    def test_actual_sectionless_elf_distinguishes_unknown_and_empty(self):
        result = self.analyze(self.approve(image(object_type=3, entry=0, soname=True), "ELF64"))
        static = result["extensions"][EXTENSION]
        self.assertEqual(static["coverage"], {"library": "COMPLETE", "import": "UNKNOWN", "export": "UNKNOWN"})
        self.assertEqual(static["observed_counts"], {"library": 0, "import": None, "export": None})

    def test_actual_nobits_schema_identity_and_feature_provenance(self):
        evidence = self.approve(image(named=True), "ELF64")
        metadata = elf.analyze_snapshot(evidence, repository=self.root, config=self.config)
        result = self.analyze(evidence)
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["sections"], metadata["sections"])
        self.assertEqual(result["extensions"]["binarylab.elf"], metadata["extensions"]["binarylab.elf"])
        self.assertEqual(result["limitations"][0]["code"], "STATIC_FEATURES_ONLY")
        self.assertNotIn("functions", result)
        schema = json.loads((ROOT / "schemas/analysis-v1.json").read_text())
        Draft202012Validator(schema).validate(result)
        static = result["extensions"][EXTENSION]
        detail = next(f for f in static["features"] if f["subject_id"] == "elf-section-2"
                      and f["name"] == "section-entropy")
        self.assertEqual((detail["section_size"], detail["sample_bytes"]), (16, 0))
        ids = {s["id"] for key in ("sections", "segments") for s in result[key]}
        for feature, extra in zip(result["features"], static["features"], strict=True):
            self.assertIn(feature["subject_id"], ids | {None})
            self.assertEqual(feature["subject_id"], extra["subject_id"])
            self.assertEqual(feature["provenance"]["engine"], extra["source_engine"])
            self.assertTrue(extra["source_version"] and extra["scope"])

    def test_replaced_snapshot_after_feature_worker_fails_closed(self):
        data = image(named=True)
        evidence = self.approve(data, "ELF64")

        def replace_worker(*args):
            self.assertEqual(os.read(args[1], len(data)), data)
            replacement = evidence.snapshot_path.with_suffix(".new")
            replacement.write_bytes(data)
            replacement.chmod(0o400)
            replacement.replace(evidence.snapshot_path)
            return b'{"examined":0,"limited":false,"elf_symbol_count":0,"rows":[]}'

        with (
            patch.object(features, "run_worker", side_effect=replace_worker),
            self.assertRaisesRegex(features.FeatureError, "SNAPSHOT_INTEGRITY_MISMATCH"),
        ):
            self.analyze(evidence)

    def test_worker_failure_and_smaller_output_limit(self):
        evidence = self.approve(image(named=True), "ELF64")
        script = self.root / "worker_probe.py"
        for source, code in (("raise SystemExit(6)", "WORKER_CRASH"),
                             ("print('x' * 5000)", "WORKER_OUTPUT_LIMIT")):
            with self.subTest(code=code):
                script.write_text(source, encoding="utf-8")
                limits = {"report_bytes": 4096, "job_seconds": 3}
                with patch.object(features, "_WORKER", script):
                    config = self.config | {"limits": self.config["limits"] | limits}
                    limited = ingest_fixture(FIXTURE, repository=self.root, config=config)
                    with self.assertRaisesRegex(features.FeatureError, code):
                        features.analyze_snapshot(limited, repository=self.root, config=config)
        self.assertTrue(evidence.snapshot_path.exists())

    def test_feature_worker_rejects_digest_mismatch(self):
        evidence = self.approve(image(named=True), "ELF64")
        with (
            evidence.snapshot_path.open("rb") as snapshot,
            self.assertRaisesRegex(WorkerError, "SNAPSHOT_INTEGRITY_MISMATCH"),
        ):
            features.run_worker(features._WORKER, snapshot.fileno(), "0" * 64, evidence.size_bytes,
                                worker.ELF_FORMAT, worker.MAX_RECORDS, self.config["limits"])

    def test_feature_worker_applies_linux_resource_limits(self):
        script = self.root / "feature_limit_probe.py"
        script.write_text(
            "import importlib.util, resource\n"
            f"spec = importlib.util.spec_from_file_location('worker', {str(features._WORKER)!r})\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(module)\n"
            "module.version = lambda _: '0.17.6'\n"
            "module._observe = lambda *_: {name: resource.getrlimit(getattr(resource, name))[0]\n"
            "    for name in ('RLIMIT_AS', 'RLIMIT_CPU', 'RLIMIT_CORE', 'RLIMIT_FSIZE')}\n"
            "raise SystemExit(module.main())\n",
            encoding="utf-8",
        )
        evidence = self.approve(image(named=True), "ELF64")
        with evidence.snapshot_path.open("rb") as snapshot:
            result = features.run_worker(script, snapshot.fileno(), evidence.binary_id[7:],
                                         evidence.size_bytes, worker.ELF_FORMAT, worker.MAX_RECORDS,
                                         {"job_seconds": 2, "report_bytes": 1024})
        limits = json.loads(result)
        self.assertTrue(0 < limits["RLIMIT_AS"] <= 512 * 1024 * 1024)
        self.assertEqual(limits["RLIMIT_CPU"], 2)
        self.assertEqual(limits["RLIMIT_CORE"], 0)
        self.assertEqual(limits["RLIMIT_FSIZE"], 0)
