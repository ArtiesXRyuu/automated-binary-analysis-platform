import hashlib
import json
import os
import shutil
import socket
import stat
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

from src.binarylab import _posix, ingest, manifest
from src.binarylab.config import config_sha256, load_config
from src.binarylab.errors import ErrorCode, IngestError

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ID = "educational-shape"
PAYLOAD = b"approved synthetic bytes"
RELATIVE = "workspace/fixtures/synthetic.bin"


@unittest.skipUnless(sys.platform == "linux", "Linux secure-open behavior")
class IngestionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.artifact = self.root / RELATIVE
        self.artifact.parent.mkdir(parents=True)
        self.artifact.write_bytes(PAYLOAD)
        self.manifest_path = self.root.joinpath(*manifest.MANIFEST_PATH)
        schema = self.root.joinpath(*manifest.SCHEMA_PATH)
        schema.parent.mkdir()
        shutil.copyfile(ROOT.joinpath(*manifest.SCHEMA_PATH), schema)
        self.config = load_config(ROOT / "configs/default.toml")
        self.record = {
            "id": FIXTURE_ID, "path": RELATIVE, "expected_size": len(PAYLOAD),
            "expected_sha256": hashlib.sha256(PAYLOAD).hexdigest(),
            "format": "ELF64", "architecture": "x86_64", "platform": "linux",
            "authorization": {"kind": "self_authored", "reference": "synthetic contract input"},
            "source": {"path": "fixtures/src/synthetic.c", "sha256": "1" * 64},
            "build": {"compiler": "synthetic", "compiler_version": "fixture-test",
                      "flags": [], "expected_source_functions": []},
        }
        self.write_manifest()

    @property
    def jobs(self):
        return self.root.joinpath(*ingest.JOBS)

    def write_manifest(self, entries=None):
        document = {"schema_version": "1.0.0",
                    "fixtures": [self.record] if entries is None else entries}
        self.manifest_path.write_text(json.dumps(document), encoding="utf-8")

    def run_ingest(self, fixture_id=FIXTURE_ID):
        return ingest.ingest_fixture(fixture_id, repository=self.root, config=self.config)

    def reject(self, code, fixture_id=FIXTURE_ID):
        with self.assertRaises(IngestError) as error:
            self.run_ingest(fixture_id)
        self.assertEqual(error.exception.code, code)
        self.assertEqual(UUID(error.exception.run_id).version, 4)
        self.assertNotIn(str(self.root), str(error.exception))
        run_dir = self.jobs / error.exception.run_id
        self.assertFalse(run_dir.exists())
        return error.exception

    def test_approved_lookup_private_snapshot_and_source_immutability(self):
        before = self.artifact.stat()
        evidence = self.run_ingest()
        self.assertEqual(evidence.fixture_id, FIXTURE_ID)
        self.assertEqual(evidence.snapshot_path.read_bytes(), self.artifact.read_bytes())
        self.assertEqual(self.artifact.read_bytes(), PAYLOAD)
        after = self.artifact.stat()
        self.assertEqual((before.st_mode, before.st_size, before.st_mtime_ns, before.st_ctime_ns),
                         (after.st_mode, after.st_size, after.st_mtime_ns, after.st_ctime_ns))
        self.assertEqual(stat.S_IMODE(evidence.snapshot_path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(evidence.snapshot_path.stat().st_mode), 0o400)
        self.assertEqual(list(evidence.snapshot_path.parent.iterdir()), [evidence.snapshot_path])
        self.assertEqual(evidence.declared_format, "ELF64")
        self.assertEqual(evidence.declared_architecture, "x86_64")
        self.assertIsNone(evidence.format)
        self.assertIsNone(evidence.architecture)
        ingest.verify_snapshot(evidence, repository=self.root, config=self.config)

    def test_run_binary_and_config_identities(self):
        first = self.run_ingest()
        self.config["limits"]["file_bytes"] -= 1
        second = self.run_ingest()
        self.assertNotEqual(first.run_id, second.run_id)
        self.assertEqual(UUID(first.run_id).version, 4)
        self.assertEqual(first.binary_id, second.binary_id)
        self.assertEqual(first.binary_id, "sha256:" + self.record["expected_sha256"])
        self.assertNotEqual(first.config_sha256, second.config_sha256)
        self.assertEqual(second.config_sha256, config_sha256(self.config))

    def test_unknown_id_and_path_as_id(self):
        first = self.reject(ErrorCode.UNKNOWN_FIXTURE, "unknown-id")
        self.write_manifest()
        second = self.reject(ErrorCode.UNKNOWN_FIXTURE, RELATIVE)
        self.assertNotEqual(first.run_id, second.run_id)

    def test_duplicate_ids(self):
        self.write_manifest([self.record, self.record])
        self.reject(ErrorCode.INVALID_MANIFEST)

    def test_malformed_and_oversized_manifests(self):
        documents = (
            b"{", b"\xff", b"[" * 1200 + b"]" * 1200,
            b'{"schema_version":"1.0.0","schema_version":"1.0.0","fixtures":[]}',
            b" " * (manifest.MAX_MANIFEST_BYTES + 1),
        )
        for document in documents:
            with self.subTest(size=len(document)):
                self.manifest_path.write_bytes(document)
                self.reject(ErrorCode.INVALID_MANIFEST)

    def test_manifest_stream_is_bounded_after_initial_stat(self):
        supplied = 0

        def growing_stream(_fd, count):
            nonlocal supplied
            self.assertLessEqual(count, _posix.CHUNK_BYTES)
            supplied += count
            return b" " * count

        with (
            _posix.repository(self.root) as root,
            patch.object(manifest, "read_chunk", side_effect=growing_stream),
            self.assertRaises(IngestError) as error,
        ):
            manifest._read_json(root, manifest.MANIFEST_PATH)
        self.assertEqual(error.exception.code, ErrorCode.INVALID_MANIFEST)
        self.assertEqual(supplied, manifest.MAX_MANIFEST_BYTES + 1)

    def test_schema_cannot_fetch_external_references(self):
        schema = self.root.joinpath(*manifest.SCHEMA_PATH)
        schema.write_text(json.dumps({"$ref": "https://example.invalid/schema"}), encoding="utf-8")
        self.reject(ErrorCode.INVALID_MANIFEST)

    def test_invalid_manifest_fields(self):
        for key, value in (
            ("expected_sha256", "not-a-digest"), ("expected_size", 1.0),
            ("format", "MACHO"), ("architecture", "arm64"), ("platform", "windows"),
        ):
            with self.subTest(key=key):
                self.write_manifest([self.record | {key: value}])
                self.reject(ErrorCode.INVALID_MANIFEST)
        self.manifest_path.write_text('{"schema_version":"2","fixtures":[]}', encoding="utf-8")
        self.reject(ErrorCode.INVALID_MANIFEST)

    def test_approval_reference_and_configuration_policy(self):
        for auth in ({"kind": "external", "reference": "copy"},
                     {"kind": "self_authored", "reference": " "}):
            with self.subTest(auth=auth):
                self.write_manifest([self.record | {"authorization": auth}])
                self.reject(ErrorCode.UNAUTHORIZED_FIXTURE)
        self.write_manifest()
        self.config["analysis"]["allowed_formats"] = ["PE64"]
        self.reject(ErrorCode.UNAUTHORIZED_FIXTURE)

    def test_manifest_path_policy(self):
        for value in ("/absolute-fixture.bin", "workspace/fixtures/../synthetic.bin",
                      "workspace/fixtures-other/synthetic.bin", "fixtures/src/synthetic.c"):
            with self.subTest(value=value):
                self.write_manifest([self.record | {"path": value}])
                self.reject(ErrorCode.UNSAFE_PATH)

    def test_final_symlink_rejected(self):
        outside = self.root / "outside"
        outside.write_bytes(PAYLOAD)
        self.artifact.unlink()
        self.artifact.symlink_to(outside)
        self.reject(ErrorCode.UNSAFE_PATH)

    def test_intermediate_symlink_rejected(self):
        target = self.root / "outside"
        target.mkdir()
        (target / "synthetic.bin").write_bytes(PAYLOAD)
        (self.artifact.parent / "redirect").symlink_to(target, target_is_directory=True)
        self.write_manifest([self.record | {"path": "workspace/fixtures/redirect/synthetic.bin"}])
        self.reject(ErrorCode.UNSAFE_PATH)

    def test_untrusted_write_permissions_rejected(self):
        self.manifest_path.chmod(0o666)
        self.reject(ErrorCode.UNSAFE_PATH)
        self.manifest_path.chmod(0o644)
        self.artifact.parent.chmod(0o777)
        self.reject(ErrorCode.UNSAFE_PATH)

    def test_non_regular_directory_and_fifo_rejected(self):
        self.artifact.unlink()
        self.artifact.mkdir()
        self.reject(ErrorCode.NON_REGULAR_FILE)
        self.artifact.rmdir()
        os.mkfifo(self.artifact)
        self.reject(ErrorCode.NON_REGULAR_FILE)

    def test_socket_rejected_without_opening_it_for_read(self):
        self.artifact.unlink()
        with socket.socket(socket.AF_UNIX) as endpoint:
            endpoint.bind(str(self.artifact))
            self.reject(ErrorCode.NON_REGULAR_FILE)

    def test_device_is_rejected_at_pin_before_read_open(self):
        real_fstat = os.fstat

        def report_device(fd):
            observed = real_fstat(fd)
            if observed.st_ino == self.artifact.stat().st_ino:
                changed = list(observed)
                changed[0] = stat.S_IFCHR | 0o600
                return os.stat_result(changed)
            return observed

        with patch.object(os, "fstat", side_effect=report_device):
            self.reject(ErrorCode.NON_REGULAR_FILE)

    def test_descriptor_is_pinned_before_reopening(self):
        replacement = self.artifact.with_suffix(".replacement")
        replacement.write_bytes(b"different contents")
        real_open = os.open

        def substitute(path, flags, *args, **kwargs):
            if str(path).startswith("/proc/self/fd/"):
                replacement.replace(self.artifact)
            return real_open(path, flags, *args, **kwargs)

        with (
            _posix.repository(self.root) as root,
            patch.object(_posix.os, "open", side_effect=substitute),
            _posix.regular_file(root, tuple(RELATIVE.split("/"))) as (fd, _),
        ):
            self.assertEqual(os.read(fd, 65536), PAYLOAD)
        self.assertNotEqual(self.artifact.read_bytes(), PAYLOAD)

    def test_wrong_size_and_hash(self):
        self.write_manifest([self.record | {"expected_size": len(PAYLOAD) - 1}])
        self.reject(ErrorCode.SIZE_MISMATCH)
        self.write_manifest([self.record | {"expected_sha256": "0" * 64}])
        self.reject(ErrorCode.HASH_MISMATCH)
        self.assertEqual(self.artifact.read_bytes(), PAYLOAD)

    def test_file_limit_preflight_and_streaming_limit(self):
        self.config["limits"]["file_bytes"] = len(PAYLOAD) - 1
        self.reject(ErrorCode.FILE_LIMIT_EXCEEDED)
        self.config["limits"]["file_bytes"] = len(PAYLOAD)
        with patch.object(ingest, "_measure", wraps=ingest._measure) as measure:
            self.run_ingest()
        self.assertEqual(measure.call_args.args[1], len(PAYLOAD))

        real_read = _posix.read_chunk

        def growth(fd, count):
            if os.fstat(fd).st_ino == self.artifact.stat().st_ino:
                with self.artifact.open("ab") as stream:
                    stream.write(b"!")
            return real_read(fd, count)

        with patch.object(_posix, "read_chunk", side_effect=growth):
            self.reject(ErrorCode.FILE_LIMIT_EXCEEDED)

    def test_premature_eof_and_interrupted_read(self):
        for mode in ("eof", "interrupt"):
            with self.subTest(mode=mode):
                real_read = os.read

                def affected(fd, count, mode=mode, real_read=real_read):
                    if os.fstat(fd).st_ino == self.artifact.stat().st_ino:
                        if mode == "interrupt":
                            raise InterruptedError
                        return b""
                    return real_read(fd, count)

                with patch.object(os, "read", side_effect=affected):
                    self.reject(ErrorCode.SIZE_MISMATCH if mode == "eof" else ErrorCode.READ_FAILED)

    def test_failed_publication_preserves_unrelated_files(self):
        self.jobs.mkdir()
        unrelated = self.jobs / "operator-note.txt"
        unrelated.write_text("keep", encoding="utf-8")
        _posix.require_secure_io()
        with (
            patch.object(_posix, "require_secure_io"),
            patch.object(os, "link", side_effect=OSError("private path")),
        ):
            self.reject(ErrorCode.SNAPSHOT_PUBLICATION_FAILED)
        self.assertEqual(list(self.jobs.iterdir()), [unrelated])
        self.assertEqual(unrelated.read_text(encoding="utf-8"), "keep")

    def test_jobs_redirect_cannot_write_outside_workdir(self):
        outside = self.root / "outside"
        outside.mkdir()
        self.jobs.symlink_to(outside, target_is_directory=True)
        self.reject(ErrorCode.UNSAFE_PATH)
        self.assertEqual(list(outside.iterdir()), [])

    def test_final_directory_fsync_failure_retracts_snapshot(self):
        real_fsync = os.fsync
        calls = 0

        def fail_final_sync(fd):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError("final directory sync")
            return real_fsync(fd)

        with patch.object(os, "fsync", side_effect=fail_final_sync):
            self.reject(ErrorCode.SNAPSHOT_PUBLICATION_FAILED)
        self.assertEqual(calls, 3)
        self.assertEqual(list(self.jobs.iterdir()), [])

    def test_invalid_config_is_rejected_without_exposing_input(self):
        self.config["private-input"] = True
        result = self.reject(ErrorCode.INVALID_CONFIGURATION)
        self.assertNotIn("private-input", str(result))

    def test_existing_job_id_is_never_overwritten(self):
        first = self.run_ingest()
        with (
            patch.object(ingest, "uuid4", return_value=UUID(first.run_id)),
            self.assertRaises(IngestError) as error,
        ):
            self.run_ingest()
        self.assertEqual(error.exception.code, ErrorCode.SNAPSHOT_PUBLICATION_FAILED)
        self.assertEqual(first.snapshot_path.read_bytes(), PAYLOAD)
        self.assertEqual(len(list(self.jobs.iterdir())), 1)

    def test_cleanup_failures_report_a_sanitized_note_and_leave_no_final_name(self):
        self.write_manifest([self.record | {"expected_sha256": "0" * 64}])
        _posix.require_secure_io()
        with (
            patch.object(_posix, "require_secure_io"),
            patch.object(os, "unlink", side_effect=PermissionError("/private/diagnostic")),
            self.assertRaises(IngestError) as error,
        ):
            self.run_ingest()
        failure = error.exception
        self.assertEqual(failure.code, ErrorCode.HASH_MISMATCH)
        self.assertEqual(failure.__notes__, [ingest._CLEANUP_NOTE])
        self.assertEqual([p.name for p in (self.jobs / failure.run_id).iterdir()],
                         [".snapshot.pending"])

    def test_malformed_evidence_is_rejected_without_echoing_invalid_ids(self):
        evidence = self.run_ingest()
        for fields in (
            {"run_id": "/private/diagnostic"},
            {"binary_id": "sha256:" + "é" * 64},
            {"binary_id": "sha256:" + "A" * 64},
            {"config_sha256": "0" * 64},
            {"size_bytes": True},
        ):
            with self.subTest(fields=fields), self.assertRaises(IngestError) as error:
                ingest.verify_snapshot(replace(evidence, **fields),
                                       repository=self.root, config=self.config)
            self.assertEqual(error.exception.code, ErrorCode.SNAPSHOT_INTEGRITY_MISMATCH)
            self.assertEqual(error.exception.run_id, None if "run_id" in fields else evidence.run_id)

    def test_integrity_rejects_relaxed_snapshot_and_job_permissions(self):
        evidence = self.run_ingest()
        for path, mode, restore in ((evidence.snapshot_path, 0o600, 0o400),
                                    (evidence.snapshot_path.parent, 0o750, 0o700)):
            with self.subTest(mode=mode):
                path.chmod(mode)
                with self.assertRaises(IngestError) as error:
                    ingest.verify_snapshot(evidence, repository=self.root, config=self.config)
                self.assertEqual(error.exception.code, ErrorCode.SNAPSHOT_INTEGRITY_MISMATCH)
                path.chmod(restore)
        ingest.verify_snapshot(evidence, repository=self.root, config=self.config)

    def test_snapshot_integrity_rejects_modified_content_and_path(self):
        evidence = self.run_ingest()
        with self.assertRaises(IngestError) as error:
            ingest.verify_snapshot(replace(evidence, snapshot_path=self.artifact),
                                   repository=self.root, config=self.config)
        self.assertEqual(error.exception.code, ErrorCode.SNAPSHOT_INTEGRITY_MISMATCH)
        evidence.snapshot_path.chmod(0o600)
        evidence.snapshot_path.write_bytes(b"X" * len(PAYLOAD))
        with self.assertRaises(IngestError) as error:
            ingest.verify_snapshot(evidence, repository=self.root, config=self.config)
        self.assertEqual(error.exception.code, ErrorCode.SNAPSHOT_INTEGRITY_MISMATCH)


class GuardTests(unittest.TestCase):
    def test_missing_descriptor_capabilities_fail_closed(self):
        with patch.object(os, "supports_dir_fd", set()), self.assertRaises(IngestError) as error:
            ingest.ingest_fixture("unknown", repository=Path("missing"), config={})
        self.assertEqual(error.exception.code, ErrorCode.UNSUPPORTED_PLATFORM)

    def test_unsupported_platform_fails_closed_before_path_access(self):
        with patch.object(sys, "platform", "win32"), self.assertRaises(IngestError) as error:
            ingest.ingest_fixture("unknown", repository=Path("missing"), config={})
        self.assertEqual(error.exception.code, ErrorCode.UNSUPPORTED_PLATFORM)
        self.assertEqual(UUID(error.exception.run_id).version, 4)
