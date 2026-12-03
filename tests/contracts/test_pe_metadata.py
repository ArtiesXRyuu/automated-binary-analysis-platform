import hashlib
import io
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator

from src.binarylab.adapters import _pe_worker, pe
from src.binarylab.adapters._transport import MAX_OUTPUT_BYTES
from src.binarylab.adapters.pe_layout import (
    UINT64_MAX,
    AddressMap,
    PeCode,
    PeError,
    Section,
    preflight,
)
from src.binarylab.config import config_sha256, load_config
from src.binarylab.errors import ErrorCode, IngestError
from src.binarylab.ingest import _posix, ingest_fixture, open_verified_snapshot

ROOT = Path(__file__).resolve().parents[2]
PE = 0x80
OPTIONAL = PE + 24
TABLE = OPTIONAL + 240
FIXTURE = "synthetic-pe-contract"


def synthetic_image() -> bytearray:
    """An inert structure assembled for API and boundary tests, with no program code."""
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, PE)
    data[PE:PE + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, PE + 4, 0x8664, 1, 0, 0, 0, 240, 0x22)
    struct.pack_into("<H", data, OPTIONAL, 0x20B)
    struct.pack_into("<IIQII", data, OPTIONAL + 16, 0x1000, 0x1000, 0x140000000, 0x1000, 0x200)
    struct.pack_into("<II", data, OPTIONAL + 56, 0x2000, 0x200)
    struct.pack_into("<HH", data, OPTIONAL + 68, 3, 0)
    struct.pack_into("<I", data, OPTIONAL + 108, 16)
    struct.pack_into("<8sIIII12xI", data, TABLE, b".text", 0x180, 0x1000, 0x200, 0x200, 0x60000020)
    return data


def configured_lief() -> bool:
    try:
        return version("lief") == "0.17.6"
    except PackageNotFoundError:
        return False


class ErrorChecks(unittest.TestCase):
    def rejects(self, code, operation, *args, **kwargs):
        with self.assertRaises(PeError) as error:
            operation(*args, **kwargs)
        self.assertEqual(error.exception.code, code)
        self.assertEqual(str(error.exception), code.value)


class LayoutTests(ErrorChecks):
    def setUp(self):
        self.image = synthetic_image()

    @staticmethod
    def inspect(data, *, file_limit=0x4000, section_limit=96):
        return preflight(bytes(data), file_limit=file_limit, section_limit=section_limit)

    def test_valid_synthetic_layout(self):
        layout = self.inspect(self.image)
        self.assertEqual(layout.header["magic"], 0x20B)
        self.assertEqual(layout.header["machine"], 0x8664)
        self.assertEqual(layout.address_map.file_offset(0x1000, 2), 0x200)

    def test_missing_or_short_dos_header(self):
        self.rejects(PeCode.INVALID_DOS_HEADER, self.inspect, self.image[:63])
        self.image[0] = 0
        self.rejects(PeCode.INVALID_DOS_HEADER, self.inspect, self.image)

    def test_invalid_pe_pointer_and_signature(self):
        for offset, code in ((32, PeCode.INVALID_DOS_HEADER), (UINT64_MAX >> 32, PeCode.INVALID_SIGNATURE)):
            with self.subTest(offset=offset):
                struct.pack_into("<I", self.image, 60, offset)
                self.rejects(code, self.inspect, self.image)
        struct.pack_into("<I", self.image, 60, PE)
        self.rejects(PeCode.INVALID_SIGNATURE, self.inspect, self.image[:PE + 3])
        self.image[PE] = 0
        self.rejects(PeCode.INVALID_SIGNATURE, self.inspect, self.image)

    def test_short_coff_optional_and_section_table(self):
        for end, code in (
            (PE + 23, PeCode.TRUNCATED_COFF_HEADER),
            (TABLE - 1, PeCode.INVALID_OPTIONAL_HEADER),
            (TABLE + 39, PeCode.INVALID_SECTION_TABLE),
        ):
            with self.subTest(end=end):
                self.rejects(code, self.inspect, self.image[:end])
        struct.pack_into("<H", self.image, PE + 6, 8)
        self.rejects(PeCode.INVALID_SECTION_TABLE, self.inspect, self.image)

    def test_unsupported_machine_and_magic(self):
        for offset, value, code in (
            (PE + 4, 0xAA64, PeCode.UNSUPPORTED_MACHINE),
            (OPTIONAL, 0x10B, PeCode.UNSUPPORTED_MAGIC),
            (OPTIONAL, 0x107, PeCode.UNSUPPORTED_MAGIC),
        ):
            with self.subTest(value=value):
                data = synthetic_image()
                struct.pack_into("<H", data, offset, value)
                self.rejects(code, self.inspect, data)

    def test_unsupported_image_classes_and_known_packing_marker(self):
        for offset, value in ((PE + 22, 0x2022), (PE + 22, 0x1022),
                              (OPTIONAL + 68, 1), (OPTIONAL + 70, 0x2000)):
            with self.subTest(offset=offset, value=value):
                data = synthetic_image()
                struct.pack_into("<H", data, offset, value)
                self.rejects(PeCode.UNSUPPORTED_IMAGE, self.inspect, data)
        struct.pack_into("<II", self.image, OPTIONAL + 112 + 14 * 8, 0x1000, 0x10)
        self.rejects(PeCode.UNSUPPORTED_IMAGE, self.inspect, self.image)
        self.image = synthetic_image()
        self.image[TABLE:TABLE + 8] = b"UPX0\0\0\0\0"
        self.rejects(PeCode.UNSUPPORTED_IMAGE, self.inspect, self.image)

    def test_configured_and_format_section_and_file_bounds(self):
        self.rejects(PeCode.SECTION_LIMIT, self.inspect, self.image, section_limit=0)
        self.rejects(PeCode.FILE_LIMIT, self.inspect, self.image, file_limit=0x3FF)
        struct.pack_into("<H", self.image, PE + 6, 0)
        self.rejects(PeCode.INVALID_SECTION_TABLE, self.inspect, self.image)
        struct.pack_into("<H", self.image, PE + 6, 97)
        self.rejects(PeCode.SECTION_LIMIT, self.inspect, self.image, section_limit=200)

    def test_bad_declared_header_size_alignment_and_directory_count(self):
        for offset, value in ((OPTIONAL + 60, 0x600), (OPTIONAL + 36, 0x300),
                              (OPTIONAL + 108, 17)):
            with self.subTest(offset=offset):
                data = synthetic_image()
                struct.pack_into("<I", data, offset, value)
                self.rejects(PeCode.INVALID_OPTIONAL_HEADER, self.inspect, data)
        struct.pack_into("<H", self.image, PE + 20, 112)
        self.image[OPTIONAL + 112:OPTIONAL + 112 + 40] = self.image[TABLE:TABLE + 40]
        self.rejects(PeCode.INVALID_OPTIONAL_HEADER, self.inspect, self.image)

    def test_raw_span_beyond_file_and_headers(self):
        for pointer, size in ((0x500, 1), (0x300, 0x200), (0x100, 0x100)):
            with self.subTest(pointer=pointer, size=size):
                struct.pack_into("<II", self.image, TABLE + 16, size, pointer)
                self.rejects(PeCode.RAW_SPAN_OUTSIDE_FILE, self.inspect, self.image)

    def test_section_alignment_entry_permissions_and_coff_bounds(self):
        struct.pack_into("<I", self.image, TABLE + 12, 0x1001)
        self.rejects(PeCode.INVALID_SECTION_TABLE, self.inspect, self.image)
        self.image = synthetic_image()
        struct.pack_into("<I", self.image, TABLE + 36, 0x40000020)
        self.rejects(PeCode.UNSUPPORTED_IMAGE, self.inspect, self.image)
        self.image = synthetic_image()
        struct.pack_into("<II", self.image, PE + 12, 0x3F8, 2)
        self.rejects(PeCode.INVALID_SECTION_TABLE, self.inspect, self.image)

    def test_low_alignment_requires_raw_pointer_to_equal_rva(self):
        data = synthetic_image()
        struct.pack_into("<III", data, OPTIONAL + 32, 0x200, 0x200, 0)
        struct.pack_into("<I", data, OPTIONAL + 16, 0x200)
        struct.pack_into("<II", data, OPTIONAL + 56, 0x600, 0x200)
        struct.pack_into("<I", data, TABLE + 12, 0x200)
        self.assertEqual(self.inspect(data).address_map.file_offset(0x200, 1), 0x200)
        struct.pack_into("<I", data, OPTIONAL + 16, 0x400)
        struct.pack_into("<I", data, TABLE + 12, 0x400)
        self.rejects(PeCode.INVALID_SECTION_TABLE, self.inspect, data)

    def test_security_directory_uses_file_offset(self):
        self.image.extend(b"\0" * 16)
        cert_at = OPTIONAL + 112 + 4 * 8
        struct.pack_into("<II", self.image, cert_at, 0x400, 16)
        layout = self.inspect(self.image)
        self.assertEqual(layout.directories[4], (0x400, 16))
        self.rejects(PeCode.UNMAPPED_ADDRESS, layout.address_map.file_offset, 0x400, 16)
        struct.pack_into("<II", self.image, cert_at, 0x400, 9)
        self.rejects(PeCode.RAW_SPAN_OUTSIDE_FILE, self.inspect, self.image)
        struct.pack_into("<II", self.image, cert_at, 0x408, 16)
        self.rejects(PeCode.RAW_SPAN_OUTSIDE_FILE, self.inspect, self.image)
        struct.pack_into("<II", self.image, cert_at, 0x220, 16)
        self.rejects(PeCode.AMBIGUOUS_MAPPING, self.inspect, self.image)

    def test_ordinary_directory_must_be_file_backed(self):
        struct.pack_into("<II", self.image, OPTIONAL + 112, 0x117F, 2)
        self.rejects(PeCode.UNMAPPED_ADDRESS, self.inspect, self.image)


class MappingTests(ErrorChecks):
    def test_file_backed_span_boundaries_and_raw_padding(self):
        mapping = AddressMap((Section(".text", 0x1000, 0x400, 0x400, 0x300, 0),),
                             0x800, 0x400, 0x2000)
        self.assertEqual(mapping.file_offset(0x1120, 4), 0x520)
        self.assertEqual(mapping.file_offset(0x12FF, 1), 0x6FF)
        self.assertEqual(mapping.file_offset(0x1300, 0), 0x700)
        for rva, count in ((0x12FF, 2), (0x1300, 1), (0x1301, 0), (0x200, 1), (0xFFF, 1)):
            with self.subTest(rva=rva, count=count):
                self.rejects(PeCode.UNMAPPED_ADDRESS, mapping.file_offset, rva, count)

    def test_zero_virtual_size_and_virtual_only_regions(self):
        mapping = AddressMap((
            Section(".data", 0x1000, 0x200, 0x80, 0, 0),
            Section(".bss", 0x2000, 0, 0, 0x80, 0),
            Section(".more", 0x3000, 0x300, 0x40, 0x80, 0),
        ), 0x400, 0x200, 0x4000)
        self.assertEqual(mapping.file_offset(0x107F, 1), 0x27F)
        self.rejects(PeCode.UNMAPPED_ADDRESS, mapping.file_offset, 0x2000, 0)
        self.rejects(PeCode.UNMAPPED_ADDRESS, mapping.file_offset, 0x3041, 1)

    def test_raw_or_virtual_overlap_is_rejected(self):
        first = Section("first", 0x1000, 0x200, 0x100, 0x100, 0)
        for second in (
            Section("virtual-alias", 0x1080, 0x300, 0x100, 0x100, 0),
            Section("raw-alias", 0x2000, 0x280, 0x100, 0x100, 0),
        ):
            self.rejects(PeCode.AMBIGUOUS_MAPPING, AddressMap, (first, second), 0x800, 0x200, 0x4000)

    def test_adjacent_empty_request_is_ambiguous(self):
        mapping = AddressMap((
            Section("first", 0x1000, 0x200, 0x100, 0x100, 0),
            Section("second", 0x1100, 0x400, 0x100, 0x100, 0),
        ), 0x800, 0x200, 0x4000)
        self.rejects(PeCode.AMBIGUOUS_MAPPING, mapping.file_offset, 0x1100, 0)

    def test_uint64_and_invalid_numbers(self):
        section = Section("limit", UINT64_MAX - 1, UINT64_MAX - 1, 1, 1, 0)
        mapping = AddressMap((section,), UINT64_MAX, 0, UINT64_MAX)
        self.assertEqual(mapping.file_offset(UINT64_MAX, 0), UINT64_MAX)
        for offset, length in ((UINT64_MAX, 1), (UINT64_MAX + 1, 0), (-1, 0), (True, 0)):
            self.rejects(PeCode.UNMAPPED_ADDRESS, mapping.file_offset, offset, length)
        bad = Section("bad", 1, UINT64_MAX, 1, 1, 0)
        self.rejects(PeCode.RAW_SPAN_OUTSIDE_FILE, AddressMap, (bad,), UINT64_MAX, 0, UINT64_MAX)


@unittest.skipUnless(sys.platform == "linux", "Linux subprocess and snapshot contract")
class WorkerTests(ErrorChecks):
    def setUp(self):
        self.data = bytes(synthetic_image())
        self.layout = preflight(self.data, file_limit=0x400, section_limit=1)
        self.limits = {"job_seconds": 1, "report_bytes": 8192}
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def run_test_script(self, content):
        script = self.directory / "test_worker.py"
        script.write_text(content, encoding="utf-8")
        with patch.object(pe, "_WORKER", script):
            return self.run_worker()

    def run_worker(self, *, digest=None, seconds=None):
        source = self.directory / "worker-input.bin"
        source.write_bytes(self.data)
        limits = self.limits if seconds is None else self.limits | {"job_seconds": seconds}
        with source.open("rb") as snapshot:
            return pe._run_worker(snapshot.fileno(), digest or hashlib.sha256(self.data).hexdigest(),
                                  self.layout, limits)

    def test_bad_worker_output_is_sanitized(self):
        for output in (b"broken", b"null", b'{"header":', b'{"header":1,"header":2}', b"[[[]]]"):
            self.rejects(PeCode.INVALID_RESPONSE, pe._check_observation, output, self.layout)
        observed = self.layout.observation()
        observed["header"] = observed["header"] | {"section_count": True}
        self.rejects(PeCode.INVALID_RESPONSE, pe._check_observation,
                     json.dumps(observed).encode(), self.layout)

    def test_parser_error_and_unexpected_exit(self):
        self.rejects(PeCode.PARSER_FAILURE, self.run_test_script, "raise SystemExit(2)\n")
        self.rejects(PeCode.WORKER_CRASH, self.run_test_script, "raise SystemExit(6)\n")

    def test_parser_exception_in_worker_is_reduced_to_fixed_exit_code(self):
        stdin = io.TextIOWrapper(io.BytesIO(self.data))
        self.addCleanup(stdin.close)
        with (
            patch.object(sys, "argv", ["worker", str(len(self.data)), "1", "16", "1",
                                       hashlib.sha256(self.data).hexdigest()]),
            patch.object(sys, "stdin", stdin),
            patch.object(_pe_worker, "_limit"),
            patch.object(_pe_worker, "version", return_value="0.17.6"),
            patch.object(_pe_worker, "_observe", side_effect=RuntimeError("private detail")),
        ):
            self.assertEqual(_pe_worker.main(), 2)

    def test_spawn_failure_is_sanitized(self):
        with patch.object(subprocess, "Popen", side_effect=OSError("private diagnostic")):
            self.rejects(PeCode.WORKER_CRASH, self.run_worker)

    def test_worker_limit_setup_failure_is_distinct(self):
        with (
            patch.object(sys, "argv", ["worker", "1024", "1", "16", "1", "0" * 64]),
            patch.object(_pe_worker, "_limit", side_effect=OSError("private diagnostic")),
            patch.object(_pe_worker, "_observe") as parser,
        ):
            self.assertEqual(_pe_worker.main(), 5)
        parser.assert_not_called()
        self.rejects(PeCode.WORKER_RESOURCE_UNAVAILABLE, self.run_test_script, "raise SystemExit(5)\n")

    def test_worker_installs_linux_resource_limits(self):
        output = self.run_test_script(
            "import importlib.util,resource\n"
            f"spec=importlib.util.spec_from_file_location('worker', {str(pe._WORKER)!r})\n"
            "worker=importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(worker)\n"
            "def inspect(*_):\n"
            "    return {k: resource.getrlimit(getattr(resource,k))[0] for k in "
            "('RLIMIT_CPU','RLIMIT_AS','RLIMIT_CORE','RLIMIT_FSIZE')}\n"
            "worker.version=lambda _: '0.17.6'\n"
            "worker._observe=inspect\n"
            "raise SystemExit(worker.main())\n"
        )
        actual = json.loads(output)
        self.assertEqual(actual["RLIMIT_CPU"], 1)
        self.assertTrue(0 < actual["RLIMIT_AS"] <= 512 * 1024 * 1024)
        self.assertEqual(actual["RLIMIT_CORE"], 0)
        self.assertEqual(actual["RLIMIT_FSIZE"], 0)

    def test_worker_rejects_digest_mismatch_before_parser(self):
        self.rejects(PeCode.SNAPSHOT_INTEGRITY, self.run_worker, digest="0" * 64, seconds=5)

    def test_timeout_and_output_limit(self):
        spawned = []
        popen = subprocess.Popen

        def capture(*args, **kwargs):
            child = popen(*args, **kwargs)
            spawned.append(child)
            return child

        with patch.object(subprocess, "Popen", side_effect=capture):
            self.rejects(PeCode.WORKER_TIMEOUT, self.run_test_script,
                         "import time\ntime.sleep(3)\n")
            self.limits["report_bytes"] = 30
            self.rejects(PeCode.OUTPUT_LIMIT, self.run_test_script,
                         "import time\nprint('x' * 100, flush=True)\ntime.sleep(3)\n")
            self.limits["report_bytes"] = 2 * MAX_OUTPUT_BYTES
            self.rejects(PeCode.OUTPUT_LIMIT, self.run_test_script,
                         f"import time\nprint('x' * {MAX_OUTPUT_BYTES + 1}, flush=True)\ntime.sleep(3)\n")
        for child in spawned:
            self.assertEqual(child.poll(), -signal.SIGKILL)
            self.assertTrue(child.stdout.closed)

    def test_worker_transport_is_read_only_and_environment_is_scrubbed(self):
        import fcntl

        with tempfile.TemporaryFile() as unrelated:
            extra = fcntl.fcntl(unrelated.fileno(), fcntl.F_DUPFD, 128)
            try:
                os.set_inheritable(extra, True)
                with patch.dict("os.environ", {"FIXTURE_TEST_PRIVATE": "discard"}):
                    output = self.run_test_script(
                        "import errno,os,sys\nassert len(sys.stdin.buffer.read()) == 1024\n"
                        f"for action in (lambda: os.write(0, b'x'), lambda: os.fstat({extra})):\n"
                        "  try:\n    action()\n  except OSError as error:\n"
                        "    assert error.errno == errno.EBADF\n  else:\n    raise AssertionError\n"
                        "print(os.environ.get('FIXTURE_TEST_PRIVATE', 'absent'))\n"
                    )
            finally:
                os.close(extra)
        self.assertEqual(output, b"absent\n")

    @unittest.skipUnless(configured_lief(), "locked LIEF 0.17.6 required")
    def test_real_lief_worker_matches_synthetic_header(self):
        payload = self.run_worker(seconds=5)
        pe._check_observation(payload, self.layout)


@unittest.skipUnless(sys.platform == "linux", "Linux secure-open contract")
class IntegrationTests(ErrorChecks):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = load_config(ROOT / "configs/default.toml")
        for name in ("fixtures/manifest.schema.json", "schemas/analysis-v1.json"):
            file = self.root / name
            file.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / name, file)
        self.fixture = self.root / "workspace/fixtures/header-shape.bin"
        self.fixture.parent.mkdir(parents=True)
        self.manifest = self.fixture.parent / "manifest-part02.json"
        self.write_fixture(bytes(synthetic_image()))

    def write_fixture(self, data):
        self.fixture.write_bytes(data)
        self.manifest.write_text(json.dumps({
            "schema_version": "1.0.0", "fixtures": [{
                "id": FIXTURE, "path": "workspace/fixtures/header-shape.bin",
                "expected_size": len(data), "expected_sha256": hashlib.sha256(data).hexdigest(),
                "format": "PE64", "architecture": "x86_64", "platform": "windows",
                "authorization": {"kind": "self_authored", "reference": "synthetic contract case"},
                "source": {"path": "fixtures/src/shape.c", "sha256": "a" * 64},
                "build": {"compiler": "synthetic", "compiler_version": "test",
                          "flags": [], "expected_source_functions": []},
            }]
        }), encoding="utf-8")

    def analyze(self, fixture_id=FIXTURE):
        return pe.analyze_fixture(fixture_id, repository=self.root, config=self.config)

    def test_unapproved_or_tampered_bytes_never_reach_worker(self):
        with patch.object(pe, "_run_worker") as worker:
            with self.assertRaises(IngestError) as error:
                self.analyze("unknown")
            self.assertEqual(error.exception.code, ErrorCode.UNKNOWN_FIXTURE)
            self.fixture.write_bytes(b"x" * 1024)
            with self.assertRaises(IngestError) as error:
                self.analyze()
            self.assertEqual(error.exception.code, ErrorCode.HASH_MISMATCH)
        worker.assert_not_called()

    def test_preflight_rejection_precedes_worker(self):
        data = bytearray(self.fixture.read_bytes())
        struct.pack_into("<H", data, OPTIONAL, 0x10B)
        self.write_fixture(bytes(data))
        with patch.object(pe, "_run_worker") as worker:
            self.rejects(PeCode.UNSUPPORTED_MAGIC, self.analyze)
        worker.assert_not_called()

    def test_snapshot_change_after_worker_is_rejected(self):
        def change_snapshot(_fd, _digest, layout, _limits):
            snapshot, = (self.root / "workspace/jobs").glob("*/snapshot.bin")
            snapshot.chmod(0o600)
            snapshot.write_bytes(b"x" * 1024)
            return json.dumps(layout.observation()).encode()

        with patch.object(pe, "_run_worker", side_effect=change_snapshot):
            self.rejects(PeCode.SNAPSHOT_INTEGRITY, self.analyze)

    def test_existing_ingestion_evidence_uses_the_verified_inode_and_rejects_replacement(self):
        evidence = ingest_fixture(FIXTURE, repository=self.root, config=self.config)
        before = evidence.snapshot_path.stat()
        original = self.fixture.read_bytes()

        def inspect_worker(fd, digest, layout, _limits):
            self.assertTrue(os.path.samestat(os.fstat(fd), before))
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
            replacement = evidence.snapshot_path.with_name("replacement")
            replacement.write_bytes(original)
            replacement.chmod(0o400)
            replacement.replace(evidence.snapshot_path)
            self.assertTrue(os.path.samestat(os.fstat(fd), before))
            self.assertEqual(hashlib.sha256(os.read(fd, len(original) + 1)).hexdigest(), digest)
            return json.dumps(layout.observation()).encode()

        with patch.object(pe, "_run_worker", side_effect=inspect_worker) as worker:
            self.rejects(PeCode.SNAPSHOT_INTEGRITY, pe.analyze_snapshot, evidence,
                         repository=self.root, config=self.config)
        with self.assertRaises(OSError):
            os.fstat(worker.call_args.args[0])

    def test_snapshot_growth_is_bounded_by_evidence_before_worker(self):
        evidence = ingest_fixture(FIXTURE, repository=self.root, config=self.config)
        with (
            io.BytesIO() as capture,
            patch.object(_posix, "read_chunk", return_value=b"x" * (evidence.size_bytes + 1)) as read,
            self.assertRaises(IngestError) as error,
            open_verified_snapshot(evidence, repository=self.root, config=self.config, output=capture),
        ):
            self.fail("A growing snapshot must not expose a verified descriptor")
        self.assertEqual(error.exception.code, ErrorCode.SNAPSHOT_INTEGRITY_MISMATCH)
        self.assertEqual(read.call_args.args[1], evidence.size_bytes + 1)

    def test_supplied_snapshot_evidence_must_still_match_approval_and_config(self):
        evidence = ingest_fixture(FIXTURE, repository=self.root, config=self.config)
        changed_config = load_config(ROOT / "configs/default.toml")
        changed_config["limits"]["job_seconds"] -= 1
        with patch.object(pe, "_run_worker") as worker:
            self.rejects(PeCode.SNAPSHOT_INTEGRITY, pe.analyze_snapshot, evidence,
                         repository=self.root, config=changed_config)
            self.rejects(PeCode.SNAPSHOT_INTEGRITY, pe.analyze_snapshot,
                         replace(evidence, fixture_id="unapproved"), repository=self.root,
                         config=self.config)
        worker.assert_not_called()

    @unittest.skipUnless(configured_lief(), "locked LIEF 0.17.6 required")
    def test_certificate_presence_states_and_file_offset_with_real_worker(self):
        for count, present, expected in ((4, False, "unknown"), (16, True, "present")):
            with self.subTest(count=count):
                data = synthetic_image()
                struct.pack_into("<I", data, OPTIONAL + 108, count)
                if present:
                    data.extend(b"\0" * 16)
                    struct.pack_into("<II", data, OPTIONAL + 112 + 4 * 8, 0x400, 16)
                self.write_fixture(bytes(data))
                details = self.analyze()["extensions"]["binarylab.pe"]
                self.assertEqual(details["authenticode_presence"], expected)
                if present:
                    self.assertEqual(details["directories"], [{
                        "index": 4, "address": {"space": "file_offset", "value": "0x400"},
                        "size_bytes": 16,
                    }])

    @unittest.skipUnless(configured_lief(), "locked LIEF 0.17.6 required")
    def test_end_to_end_synthetic_manifest_worker_and_schema(self):
        original = self.fixture.read_bytes()
        result = self.analyze()
        schema = json.loads((ROOT / "schemas/analysis-v1.json").read_text())
        Draft202012Validator(schema).validate(result)
        self.assertEqual(result["binary_id"], "sha256:" + hashlib.sha256(original).hexdigest())
        self.assertEqual(result["config_sha256"], config_sha256(self.config))
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["sections"][0]["provenance"]["engine"], "lief")
        self.assertEqual(result["sections"][0]["id"], "pe-section-1")
        details = result["extensions"]["binarylab.pe"]
        self.assertEqual(details["entry_point"], {"space": "pe_rva", "value": "0x1000"})
        self.assertEqual(details["entry_file_offset"], {"space": "file_offset", "value": "0x200"})
        self.assertEqual(details["preferred_image_base"], "0x140000000")
        self.assertEqual(details["preferred_entry_va"], "0x140001000")
        self.assertIsNone(details["runtime_image_base"])
        self.assertEqual(details["authenticode_presence"], "not_observed")
        self.assertEqual(self.fixture.read_bytes(), original)
