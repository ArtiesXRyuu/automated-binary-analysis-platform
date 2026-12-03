"""Inert structural and worker contract cases for the ELF metadata adapter."""

import hashlib
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator

from scripts.verify_elf_metadata import compare_loads
from src.binarylab.adapters import elf
from src.binarylab.adapters._span import UINT64_MAX
from src.binarylab.adapters.elf_layout import (
    ElfCode,
    ElfError,
    LoadMap,
    Segment,
    preflight,
)
from src.binarylab.config import load_config
from src.binarylab.errors import ErrorCode, IngestError
from src.binarylab.ingest import ingest_fixture

ROOT = Path(__file__).resolve().parents[2]
BASE = 0x400000
SIZE = 0x300
TABLE = 0x180
NAMES = 0x100
FIXTURE = "elf-header-contract"


def image(*, named=False, object_type=2, entry=BASE + 0x80, soname=False):
    """Build only headers, optional section names and an optional SONAME table."""
    data = bytearray(SIZE)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, object_type, 62, 1, entry, 64,
                     TABLE if named else 0, 0, 64, 56, 2 if soname else 1,
                     64 if named else 0, 3 if named else 0, 1 if named else 0)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 0, BASE, BASE, SIZE, SIZE + 32, 4096)
    if named:
        names = b"\0.shstrtab\0.bss\0"
        data[NAMES:NAMES + len(names)] = names
        struct.pack_into("<IIQQQQIIQQ", data, TABLE + 64, 1, 3, 0, 0,
                         NAMES, len(names), 0, 0, 1, 0)
        struct.pack_into("<IIQQQQIIQQ", data, TABLE + 128, 11, 8, 3, BASE + SIZE,
                         SIZE + 8, 16, 0, 0, 8, 0)
    if soname:
        struct.pack_into("<IIQQQQQQ", data, 120, 2, 4, 0x200, BASE + 0x200, BASE + 0x200, 64, 64, 8)
        struct.pack_into("<qQqQqQqQ", data, 0x200, 5, BASE + 0x240, 10, 9, 14, 1, 0, 0)
        data[0x240:0x249] = b"\0test.so\0"
    return data


def inspect(data, *, file_limit=4096, section_limit=96):
    return preflight(bytes(data), file_limit=file_limit, section_limit=section_limit)


def locked_lief():
    try:
        return version("lief") == "0.17.6"
    except PackageNotFoundError:
        return False


class ErrorChecks(unittest.TestCase):
    def rejects(self, code, operation, *args, **kwargs):
        with self.assertRaises(ElfError) as error:
            operation(*args, **kwargs)
        self.assertEqual(error.exception.code, code)
        self.assertEqual(str(error.exception), code.value)


class LayoutTests(ErrorChecks):
    def reject_fields(self, cases):
        for offset, encoding, value, code in cases:
            with self.subTest(offset=offset, value=value):
                data = image(named=True)
                struct.pack_into("<" + encoding, data, offset, value)
                self.rejects(code, inspect, data)

    def test_valid_header_tables_and_nobits(self):
        layout = inspect(image(named=True))
        self.assertEqual(layout.header["machine"], 62)
        self.assertEqual(len(layout.mapping.segments), 1)
        self.assertEqual([s.name for s in layout.sections], ["", ".shstrtab", ".bss"])
        self.assertEqual(layout.sections[2].offset, SIZE + 8)
        self.assertEqual(layout.sections[2].size, 16)

    def test_invalid_ident_and_truncated_header(self):
        self.rejects(ElfCode.INVALID_IDENT, inspect, image()[:15])
        self.rejects(ElfCode.INVALID_HEADER, inspect, image()[:63])
        self.reject_fields([(0, "B", 0, ElfCode.INVALID_IDENT), (6, "B", 0, ElfCode.INVALID_IDENT)])

    def test_unsupported_class_encoding_machine_and_type(self):
        self.reject_fields([
            (4, "B", 1, ElfCode.UNSUPPORTED_CLASS), (5, "B", 2, ElfCode.UNSUPPORTED_ENDIAN),
            (18, "H", 40, ElfCode.UNSUPPORTED_MACHINE), (18, "H", 183, ElfCode.UNSUPPORTED_MACHINE),
            (16, "H", 0, ElfCode.UNSUPPORTED_TYPE), (16, "H", 1, ElfCode.UNSUPPORTED_TYPE),
            (16, "H", 4, ElfCode.UNSUPPORTED_TYPE),
        ])

    def test_header_length_and_object_version(self):
        self.reject_fields([(20, "I", 0, ElfCode.INVALID_HEADER), (52, "H", 63, ElfCode.INVALID_HEADER)])

    def test_configured_limits_and_program_ceiling(self):
        self.rejects(ElfCode.FILE_LIMIT, inspect, image(), file_limit=SIZE - 1)
        self.rejects(ElfCode.SECTION_LIMIT, inspect, image(named=True), section_limit=2)
        self.reject_fields([(56, "H", 257, ElfCode.PROGRAM_LIMIT)])

    def test_table_ranges_and_entry_sizes(self):
        self.rejects(ElfCode.INVALID_PROGRAM_TABLE, inspect, image()[:119])
        self.rejects(ElfCode.INVALID_SECTION_TABLE, inspect, image(named=True)[:TABLE + 191])
        self.reject_fields([
            (32, "Q", UINT64_MAX, ElfCode.INVALID_PROGRAM_TABLE),
            (32, "Q", 72 + 1, ElfCode.INVALID_PROGRAM_TABLE),
            (54, "H", 55, ElfCode.INVALID_PROGRAM_TABLE),
            (56, "H", 0, ElfCode.INVALID_PROGRAM_TABLE),
            (40, "Q", 64, ElfCode.INVALID_SECTION_TABLE),
            (40, "Q", 0, ElfCode.INVALID_SECTION_TABLE),
            (58, "H", 63, ElfCode.INVALID_SECTION_TABLE),
            (62, "H", 3, ElfCode.INVALID_SECTION_TABLE),
        ])

    def test_extended_sentinels_and_sectionless(self):
        self.reject_fields([
            (56, "H", 0xFFFF, ElfCode.UNSUPPORTED_VARIANT),
            (60, "H", 0, ElfCode.UNSUPPORTED_VARIANT),
            (60, "H", 0xFF00, ElfCode.UNSUPPORTED_VARIANT),
            (62, "H", 0xFFFF, ElfCode.UNSUPPORTED_VARIANT),
            (TABLE + 32, "Q", 100, ElfCode.UNSUPPORTED_VARIANT),
        ])
        self.assertEqual(inspect(image()).sections, ())
        data = image()
        struct.pack_into("<H", data, 58, 64)
        self.assertEqual(inspect(data).sections, ())
        struct.pack_into("<H", data, 58, 63)
        self.rejects(ElfCode.INVALID_SECTION_TABLE, inspect, data)

    def test_section_names_and_spans(self):
        self.reject_fields([
            (NAMES, "B", 41, ElfCode.INVALID_SECTION_NAME),
            (NAMES + 15, "B", 41, ElfCode.INVALID_SECTION_NAME),
            (NAMES + 1, "B", 0xFF, ElfCode.INVALID_SECTION_NAME),
            (TABLE + 64 + 4, "I", 1, ElfCode.INVALID_SECTION_NAME),
            (TABLE + 128, "I", 17, ElfCode.INVALID_SECTION_NAME),
            (TABLE + 64 + 24, "Q", SIZE, ElfCode.INVALID_SECTION),
            (TABLE + 64 + 40, "I", 3, ElfCode.INVALID_SECTION),
            (TABLE + 128 + 48, "Q", 3, ElfCode.INVALID_SECTION),
            (TABLE + 128 + 16, "Q", UINT64_MAX, ElfCode.INVALID_SECTION),
        ])

    def test_segment_bounds_alignment_and_congruence(self):
        self.reject_fields([
            (64 + 32, "Q", SIZE + 1, ElfCode.INVALID_SEGMENT),
            (64 + 40, "Q", SIZE - 1, ElfCode.INVALID_SEGMENT),
            (64 + 48, "Q", 3, ElfCode.INVALID_SEGMENT),
            (64 + 16, "Q", BASE + 1, ElfCode.INVALID_SEGMENT),
            (64 + 24, "Q", UINT64_MAX, ElfCode.INVALID_SEGMENT),
            (64 + 40, "Q", UINT64_MAX, ElfCode.INVALID_SEGMENT),
        ])

    def test_exec_dyn_pie_and_soname_are_distinct(self):
        self.assertEqual(elf._image_kind(inspect(image())), "executable")
        self.assertIsNone(elf._image_kind(inspect(image(object_type=3))))
        data = image(object_type=3, entry=0, soname=True)
        self.assertEqual(elf._image_kind(inspect(data)), "shared_library")
        struct.pack_into("<H", data, 56, 3)
        struct.pack_into("<IIQQQQQQ", data, 176, 3, 4, 0x260, BASE + 0x260, BASE + 0x260, 8, 8, 1)
        self.assertIsNone(elf._image_kind(inspect(data)))
        struct.pack_into("<qQ", data, 0x220, 0x6FFFFFFB, 0x08000000)
        self.assertIsNone(elf._image_kind(inspect(data)))
        struct.pack_into("<Q", data, 24, BASE + 0x80)
        self.assertEqual(elf._image_kind(inspect(data)), "pie")

    def test_soname_reference_needs_bounded_name_and_string_table(self):
        for offset, value in ((0x228, 0), (0x228, 9), (0x208, BASE + SIZE), (0x218, 8)):
            with self.subTest(offset=offset, value=value):
                data = image(object_type=3, entry=0, soname=True)
                struct.pack_into("<Q", data, offset, value)
                self.rejects(ElfCode.INVALID_SEGMENT, inspect, data)
        data = image(object_type=3, entry=0, soname=True)
        struct.pack_into("<q", data, 0x210, 14)
        self.rejects(ElfCode.INVALID_SEGMENT, inspect, data)

    def test_allocated_section_address_must_respect_alignment(self):
        self.reject_fields([(TABLE + 128 + 16, "Q", BASE + SIZE + 1, ElfCode.INVALID_SECTION)])


class LoadMapTests(ErrorChecks):
    @staticmethod
    def segment(va=BASE, *, offset=0x20, file_size=0x40, memory_size=0x50, kind=1):
        return Segment(kind, 4, offset, va, va, file_size, memory_size, 1)

    def test_file_backed_exact_end_and_memory_only_ranges(self):
        mapping = LoadMap((self.segment(),), 0x60)
        self.assertEqual(mapping.file_offset(BASE, 0x40), 0x20)
        self.assertEqual(mapping.file_offset(BASE + 0x3F, 1), 0x5F)
        self.assertEqual(mapping.file_offset(BASE + 0x40, 0), 0x60)
        for va, length in ((BASE - 1, 1), (BASE + 0x3F, 2), (BASE + 0x40, 1),
                           (BASE + 0x48, 0), (BASE, -1), (BASE, True)):
            with self.subTest(va=va, length=length):
                self.rejects(ElfCode.UNMAPPED_ADDRESS, mapping.file_offset, va, length)

    def test_overlapping_loads_and_other_segment_types(self):
        main = self.segment()
        overlap = self.segment(BASE + 0x10, offset=0x30, file_size=8, memory_size=8)
        self.rejects(ElfCode.AMBIGUOUS_MAPPING, LoadMap((main, main), 0x60).file_offset, BASE, 1)
        self.rejects(ElfCode.AMBIGUOUS_MAPPING, LoadMap((main, overlap), 0x60).file_offset, BASE, 0x20)
        virtual = self.segment(BASE + 0x20, file_size=0, memory_size=8)
        self.rejects(ElfCode.AMBIGUOUS_MAPPING, LoadMap((main, virtual), 0x60).file_offset, BASE + 0x20, 1)
        overlay = self.segment(BASE, kind=4)
        empty = self.segment(file_size=0, memory_size=0)
        self.assertEqual(LoadMap((main, overlay, empty), 0x60).file_offset(BASE, 0x40), 0x20)

    def test_integer_boundary_and_snapshot_length(self):
        near_max = self.segment(UINT64_MAX - 1, offset=0, file_size=1, memory_size=1)
        mapping = LoadMap((near_max,), 1)
        self.assertEqual(mapping.file_offset(UINT64_MAX, 0), 1)
        self.rejects(ElfCode.UNMAPPED_ADDRESS, mapping.file_offset, UINT64_MAX, 1)
        self.rejects(ElfCode.UNMAPPED_ADDRESS, mapping.file_offset, UINT64_MAX + 1, 0)
        self.rejects(ElfCode.INVALID_SEGMENT, LoadMap, (near_max,), 0)
        overflow = self.segment(UINT64_MAX - 1, offset=0, file_size=2, memory_size=2)
        self.rejects(ElfCode.INVALID_SEGMENT, LoadMap, (overflow,), 2)


@unittest.skipUnless(sys.platform == "linux", "Linux worker and ingestion contracts")
class WorkerTests(ErrorChecks):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = load_config(ROOT / "configs/default.toml")
        for name in ("fixtures/manifest.schema.json", "schemas/analysis-v1.json"):
            schema = self.root / name
            schema.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / name, schema)
        self.fixture = self.root / "workspace/fixtures/elf-headers.bin"
        self.fixture.parent.mkdir(parents=True)
        self.manifest = self.fixture.parent / "manifest-part02.json"
        self.approve(image(named=True))

    def approve(self, data):
        self.fixture.write_bytes(data)
        self.manifest.write_text(json.dumps({"schema_version": "1.0.0", "fixtures": [{
            "id": FIXTURE, "path": "workspace/fixtures/elf-headers.bin",
            "expected_size": len(data), "expected_sha256": hashlib.sha256(data).hexdigest(),
            "format": "ELF64", "architecture": "x86_64", "platform": "linux",
            "authorization": {"kind": "self_authored", "reference": "inert ELF contract headers"},
            "source": {"path": "fixtures/src/shape.c", "sha256": "a" * 64},
            "build": {"compiler": "synthetic", "compiler_version": "test",
                      "flags": [], "expected_source_functions": []},
        }]}), encoding="utf-8")

    def analyze(self, fixture=FIXTURE):
        return elf.analyze_fixture(fixture, repository=self.root, config=self.config)

    def test_malformed_worker_and_type_disagreement(self):
        layout = inspect(image())
        observation = layout.observation()
        observation["pie"] = 0
        for payload in (b"null", b"\xff", b"{", b'{"pie":true,"pie":false}', json.dumps(observation).encode()):
            self.rejects(ElfCode.INVALID_RESPONSE, elf._check_observation, payload, layout)

    def test_real_transport_terminates_timeouts_and_caps_output(self):
        script = self.root / "stub.py"
        popen = subprocess.Popen
        spawned = []

        def capture(*args, **kwargs):
            process = popen(*args, **kwargs)
            spawned.append(process)
            return process

        for source, code in (
            ("import time\ntime.sleep(10)\n", ElfCode.WORKER_TIMEOUT),
            ("raise SystemExit(15)\n", ElfCode.WORKER_CRASH),
            ("import time\nprint('x' * 4096, flush=True)\ntime.sleep(10)\n", ElfCode.OUTPUT_LIMIT),
        ):
            with self.subTest(code=code):
                script.write_text(source, encoding="utf-8")
                with (
                    patch.object(elf, "_WORKER", script),
                    patch.object(subprocess, "Popen", side_effect=capture),
                    self.fixture.open("rb") as stream,
                ):
                    data = self.fixture.read_bytes()
                    self.rejects(code, elf._run_worker, stream.fileno(), hashlib.sha256(data).hexdigest(),
                                 inspect(data), {"job_seconds": 1, "report_bytes": 1024})
                self.assertEqual(spawned[-1].poll(), 15 if code == ElfCode.WORKER_CRASH else -signal.SIGKILL)
                self.assertTrue(spawned[-1].stdout.closed)

    def test_elf_worker_applies_linux_resource_limits(self):
        script = self.root / "limit_probe.py"
        script.write_text(
            "import importlib.util, resource\n"
            f"spec = importlib.util.spec_from_file_location('worker', {str(elf._WORKER)!r})\n"
            "worker = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(worker)\n"
            "def observe(*_):\n"
            "    return {key: resource.getrlimit(getattr(resource, key))[0]\n"
            "            for key in ('RLIMIT_CPU', 'RLIMIT_AS', 'RLIMIT_CORE', 'RLIMIT_FSIZE')}\n"
            "worker._observe = observe\n"
            "worker.version = lambda _: '0.17.6'\n"
            "raise SystemExit(worker.main())\n",
            encoding="utf-8",
        )
        data = self.fixture.read_bytes()
        with patch.object(elf, "_WORKER", script), self.fixture.open("rb") as stream:
            result = elf._run_worker(stream.fileno(), hashlib.sha256(data).hexdigest(), inspect(data),
                                     {"job_seconds": 2, "report_bytes": 1024})
        limits = json.loads(result)
        self.assertEqual(limits["RLIMIT_CPU"], 2)
        self.assertTrue(0 < limits["RLIMIT_AS"] <= 512 * 1024 * 1024)
        self.assertEqual(limits["RLIMIT_CORE"], 0)
        self.assertEqual(limits["RLIMIT_FSIZE"], 0)

    def test_unapproved_tampered_and_invalid_bytes_do_not_reach_lief(self):
        with patch.object(elf, "_run_worker") as worker:
            with self.assertRaises(IngestError) as error:
                self.analyze("unknown")
            self.assertEqual(error.exception.code, ErrorCode.UNKNOWN_FIXTURE)
            self.fixture.write_bytes(bytes(SIZE))
            with self.assertRaises(IngestError) as error:
                self.analyze()
            self.assertEqual(error.exception.code, ErrorCode.HASH_MISMATCH)
            self.approve(bytes(SIZE))
            self.rejects(ElfCode.INVALID_IDENT, self.analyze)
        worker.assert_not_called()

    def test_config_drift_and_manifest_revocation_precede_worker(self):
        evidence = ingest_fixture(FIXTURE, repository=self.root, config=self.config)
        different = deepcopy(self.config)
        different["limits"]["job_seconds"] -= 1
        with patch.object(elf, "_run_worker") as worker:
            self.rejects(ElfCode.SNAPSHOT_INTEGRITY, elf.analyze_snapshot, evidence,
                         repository=self.root, config=different)
            self.approve(image())
            self.rejects(ElfCode.SNAPSHOT_INTEGRITY, elf.analyze_snapshot, evidence,
                         repository=self.root, config=self.config)
        worker.assert_not_called()

    @unittest.skipUnless(locked_lief(), "locked LIEF 0.17.6 required")
    def test_worker_rejects_wrong_digest_and_size(self):
        data = self.fixture.read_bytes()
        layout = inspect(data)
        limits = {"job_seconds": 3, "report_bytes": 8192}
        with self.fixture.open("rb") as stream:
            self.rejects(ElfCode.SNAPSHOT_INTEGRITY, elf._run_worker, stream.fileno(), "0" * 64,
                         layout, limits)
        self.fixture.write_bytes(data[:-1])
        with self.fixture.open("rb") as stream:
            self.rejects(ElfCode.SNAPSHOT_INTEGRITY, elf._run_worker, stream.fileno(),
                         hashlib.sha256(data).hexdigest(), layout, limits)

    def test_snapshot_inode_replacement_after_worker_is_rejected(self):
        evidence = ingest_fixture(FIXTURE, repository=self.root, config=self.config)
        data = self.fixture.read_bytes()

        def replace_snapshot(fd, digest, layout, limits):
            self.assertEqual(os.read(fd, SIZE), data)
            self.assertEqual(digest, hashlib.sha256(data).hexdigest())
            snapshot = self.root / evidence.snapshot_path
            replacement = snapshot.with_suffix(".replacement")
            replacement.write_bytes(data)
            replacement.chmod(0o400)
            replacement.replace(snapshot)
            return json.dumps(layout.observation()).encode()

        with patch.object(elf, "_run_worker", side_effect=replace_snapshot):
            self.rejects(ElfCode.SNAPSHOT_INTEGRITY, elf.analyze_snapshot, evidence,
                         repository=self.root, config=self.config)

    @unittest.skipUnless(locked_lief(), "locked LIEF 0.17.6 required")
    def test_real_lief_named_sections_schema_and_unique_ids(self):
        document = self.analyze()
        schema = json.loads((ROOT / "schemas/analysis-v1.json").read_text(encoding="utf-8"))
        Draft202012Validator(schema).validate(document)
        self.assertEqual(document["status"], "PARTIAL")
        self.assertEqual(document["address_spaces"], ["file_offset", "elf_link_va"])
        self.assertIsNone(document["sections"][1]["virtual_span"])
        self.assertIsNone(document["sections"][2]["file_span"])
        self.assertEqual(document["sections"][2]["virtual_span"]["size_bytes"], 16)
        ids = [record["id"] for key in ("sections", "segments") for record in document[key]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(document["extensions"]["binarylab.elf"]["entry_file_offset"]["value"], "0x80")

    @unittest.skipUnless(locked_lief(), "locked LIEF 0.17.6 required")
    def test_real_lief_sectionless_zero_entry_soname(self):
        self.approve(image(object_type=3, entry=0, soname=True))
        document = self.analyze()
        details = document["extensions"]["binarylab.elf"]
        self.assertEqual(details["image_kind"], "shared_library")
        self.assertEqual(details["entry_mapping"], "absent")
        self.assertIsNone(details["entry_point"])
        self.assertIsNone(details["entry_file_offset"])
        self.assertIsNone(details["runtime_load_address"])
        self.assertTrue(details["sectionless"])
        self.assertEqual(document["sections"], [])


class ReferenceComparisonTests(unittest.TestCase):
    def test_changed_reference_permissions_are_detected(self):
        document = {"segments": [{"kind": "PT_LOAD"}]}
        details = {"segments": [{
            "file_offset": {"value": "0x0"}, "link_va": {"value": "0x400000"},
            "declared_physical_address": "0x400000", "file_size": 256, "memory_size": 256,
            "permissions": ["read", "execute"], "alignment": 4096,
        }]}
        row = "  LOAD  0x0 0x400000 0x400000 0x100 0x100 R E 0x1000\n"
        self.assertEqual(len(compare_loads(FIXTURE, document, details, row)), 1)
        with self.assertRaisesRegex(ValueError, "LOAD 0 permissions"):
            compare_loads(FIXTURE, document, details, row.replace("R E", "RW "))
