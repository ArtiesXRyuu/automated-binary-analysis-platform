"""Bounded headless publication and address-mapping contracts."""

import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_elf_metadata import BASE, image

from src.binarylab import ghidra
from src.binarylab.adapters import ghidra_evidence as report
from src.binarylab.adapters import ghidra_process as runner
from src.binarylab.config import load_config
from src.binarylab.ingest import ingest_fixture

ROOT = Path(__file__).resolve().parents[2]
DATA = bytes(image())
DIGEST = hashlib.sha256(DATA).hexdigest()
DELTA = 0x200000
START = BASE + DELTA + 0x80


def header():
    return {
        "kind": "header", "version": 1, "engine": "12.2", "java": "25.0.5.1+2-LTS", "sha256": DIGEST,
        "loader": "Executable and Linking Format (ELF)", "language": "x86:LE:64:default", "compiler": "gcc",
        "image_base": hex(BASE + DELTA), "space": "ram", "heap_bytes": 768 * 1024 * 1024, "processors": 2,
        "mappings": [{"start": hex(START), "size": 64, "execute": True, "offset": 0x80}],
    }


def observation():
    return {"kind": "function", "space": "ram", "entry": hex(START), "name": "candidate", "body_count": 4,
            "ranges": [{"space": "ram", "start": hex(START), "size": 2},
                       {"space": "ram", "start": hex(START + 8), "size": 2}],
            "external": False, "thunk": False, "source": "ANALYSIS"}


def export(*rows, metadata=None, limited=False):
    end = {"kind": "done", "functions": sum(r["kind"] == "function" for r in rows),
           "instructions": sum(r["kind"] == "instruction" for r in rows), "limited": limited}
    return b"".join(json.dumps(row).encode() + b"\n" for row in (metadata or header(), *rows, end))


class EvidenceTests(unittest.TestCase):
    def normalize(self, raw, *, ranges=()):
        document = {"extensions": {"binarylab.disassembly": {"ranges": ranges, "capstone_version": "5.0.9"}}}
        evidence = SimpleNamespace(declared_format="ELF64", binary_id="sha256:" + DIGEST)
        return report.normalize(raw, DATA, evidence, document,
                                {"functions": 3, "instructions": 256, "file_bytes": 4096, "sections": 96})

    def test_real_range_shape_keeps_discontiguous_body_and_derived_address(self):
        functions, extra = self.normalize(export(observation()))
        self.assertEqual(extra["program_to_normalized_delta"], DELTA)
        self.assertEqual(functions[0]["entry"], {"space": "elf_link_va", "value": hex(BASE + 0x80)})
        self.assertEqual([r["start"]["value"] for r in functions[0]["ranges"]],
                         [hex(BASE + 0x80), hex(BASE + 0x88)])
        self.assertEqual(extra["function_details"][0]["body_count"], 4)
        self.assertEqual(extra["function_details"][0]["symbol_source"], "ANALYSIS")
        self.assertEqual(extra["function_details"][0]["interpretation"], "analysis_candidate")

    def test_external_stays_separate_and_empty_collection_is_observed(self):
        external = observation() | {"space": "EXTERNAL", "entry": "0x1", "ranges": [], "body_count": 0,
                                    "external": True, "thunk": True, "source": "IMPORTED"}
        functions, extra = self.normalize(export(external))
        self.assertEqual(functions, [])
        self.assertIsNone(extra["function_details"][0]["normalized_entry"])
        self.assertTrue(extra["function_details"][0]["thunk"])
        self.assertEqual(self.normalize(export())[1]["coverage"], "OBSERVED")

    def test_finalized_bounded_export_retains_partial_body(self):
        function = observation() | {"ranges": None}
        functions, extra = self.normalize(export(function, limited=True))
        self.assertIsNone(functions[0]["ranges"])
        self.assertEqual(functions[0]["status"], "PARTIAL")
        self.assertEqual(extra["coverage"], "PARTIAL")

    def test_timeout_or_incomplete_export_is_not_returned(self):
        for raw, code in ((b'{"kind":"timeout"}\n', "GHIDRA_ANALYSIS_TIMEOUT"),
                          (export(observation())[:-1], "GHIDRA_INCOMPLETE_EXPORT"),
                          (b'{"kind":"header"}\n', "GHIDRA_INCOMPLETE_EXPORT"),
                          (b'{"kind":\n', "GHIDRA_INVALID_EXPORT"),
                          (b'{"kind":"header","kind":"header"}\n', "GHIDRA_INVALID_EXPORT")):
            with self.subTest(code=code), self.assertRaisesRegex(runner.GhidraError, code):
                self.normalize(raw)

    def test_rejects_wrong_binary_or_architecture_and_invalid_ranges(self):
        variants = [
            export(observation(), metadata=header() | {"sha256": "0" * 64}),
            export(observation(), metadata=header() | {"language": "x86:LE:32:default"}),
            export(observation(), metadata=header() | {"loader": "Raw Binary"}),
            export(observation() | {"body_count": 99}),
            export(observation() | {"entry": "0x0"}),
            export(observation(), observation()),
            export(observation() | {"ranges": [{"space": "ram", "start": hex(START), "size": 0}]}),
            export(observation() | {"name": "bad\x1b"}),
        ]
        for raw in variants:
            with self.subTest(raw=raw[:75]), self.assertRaisesRegex(runner.GhidraError, "GHIDRA_INVALID_EXPORT"):
                self.normalize(raw)

    def test_rejects_unsupported_symbol_spaces_and_unmarked_truncation(self):
        for raw in (
            export(observation(), metadata=header() | {"space": "custom"}),
            export(observation() | {"space": "custom"}),
            export(observation() | {"ranges": [{"space": "EXTERNAL", "start": hex(START), "size": 4}]}),
            export(observation() | {"ranges": None}),
        ):
            with self.subTest(raw=raw[:75]), self.assertRaisesRegex(runner.GhidraError, "GHIDRA_INVALID_EXPORT"):
                self.normalize(raw)

    def test_duplicate_footer_and_trailing_records_are_rejected(self):
        raw = export(observation())
        footer = raw.splitlines()[-1]
        for extra in (footer, b'{"kind":"header"}', b"null"):
            with self.subTest(extra=extra), self.assertRaises(runner.GhidraError):
                self.normalize(raw + extra + b"\n")

    def test_single_oversized_record_is_rejected_before_json_parsing(self):
        raw = export(observation() | {"name": "x" * runner.MAX_EXPORT_RECORD_BYTES})
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_EXPORT_RECORD_LIMIT"):
            self.normalize(raw)

    def test_rejects_unverified_slide(self):
        maps = [{"start": hex(START), "size": 64, "execute": True, "offset": len(DATA) - 64},
                {"start": hex(START + 0x100), "size": 64, "execute": True, "offset": 0x80}]
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_UNVERIFIED_ADDRESS_MAPPING"):
            self.normalize(export(metadata=header() | {"mappings": maps}))

    def test_comparison_reports_alias_match_and_actual_disagreement(self):
        requested = {"id": "symbol-test", "requested_bytes": 4,
                     "requested_start": {"value": hex(BASE + 0x80)}, "file_offset": {"value": "0x80"},
                     "instructions": [
                         {"address": {"value": hex(BASE + 0x80)}, "size_bytes": 2,
                          "mnemonic": "setne", "bytes_hex": "0000"},
                         {"address": {"value": hex(BASE + 0x82)}, "size_bytes": 2,
                          "mnemonic": "nop", "bytes_hex": "0000"},
                     ]}
        first = {"kind": "instruction", "range": 0, "start": hex(START), "size": 2,
                 "mnemonic": "SETNZ", "bytes": "0000"}
        second = first | {"start": hex(START + 2), "mnemonic": "RET"}
        _, extra = self.normalize(export(first, second), ranges=[requested])
        comparison, = extra["comparisons"]
        self.assertEqual(comparison["matched"][0]["mnemonic"], "setne")
        self.assertEqual(comparison["divergent"][0]["ghidra"]["mnemonic"], "ret")


@unittest.skipUnless(sys.platform == "linux", "Linux process and ingestion contracts")
class ProcessTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_missing_or_incompatible_installation(self):
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_TOOLCHAIN_UNAVAILABLE"):
            runner.GhidraToolchain(self.root / "missing", self.root / "jdk").validate()
        for name, value in {
            "g/support/analyzeHeadless": "", "g/Ghidra/application.properties": "application.version=0",
            "j/bin/java": "", "j/bin/javac": "", "j/release": 'JAVA_RUNTIME_VERSION="0"\n',
        }.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value, encoding="utf-8")
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_INCOMPATIBLE_TOOLCHAIN"):
            runner.GhidraToolchain(self.root / "g", self.root / "j").validate()

    def test_headless_reports_exit_and_log_overflow(self):
        for source, code in (("raise SystemExit(7)", "GHIDRA_PROCESS_FAILED"),
                             ("print('x' * 10000)", "GHIDRA_WORKER_OUTPUT_LIMIT")):
            with self.subTest(code=code), self.assertRaisesRegex(runner.GhidraError, code):
                runner._headless([sys.executable, "-c", source], self.root, {}, 1024, 2)

    def test_headless_timeout_reaps_and_closes_output(self):
        started = []
        popen = subprocess.Popen

        def capture(*args, **kwargs):
            process = popen(*args, **kwargs)
            started.append(process)
            return process

        with (
            patch.object(subprocess, "Popen", side_effect=capture),
            self.assertRaisesRegex(runner.GhidraError, "GHIDRA_WORKER_TIMEOUT"),
        ):
            runner._headless([sys.executable, "-c", "import time; time.sleep(20)"], self.root, {}, 1024, 1)
        self.assertEqual(started[0].poll(), -signal.SIGKILL)
        self.assertTrue(started[0].stdout.closed and started[0].stderr.closed)

    def test_headless_exit_terminates_background_process_in_job_group(self):
        code = (
            "import pathlib, subprocess, sys\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'],\n"
            "    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            "pathlib.Path('child.pid').write_text(str(child.pid))\n"
            "raise SystemExit(int(sys.argv[1]))\n"
        )
        for exit_code in (0, 7):
            command = [sys.executable, "-c", code, str(exit_code)]
            if exit_code:
                with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_PROCESS_FAILED"):
                    runner._headless(command, self.root, {}, 1024, 2)
            else:
                self.assertEqual(runner._headless(command, self.root, {}, 1024, 2)[1], 0)
            status = Path("/proc") / (self.root / "child.pid").read_text() / "status"
            for _ in range(40):
                try:
                    if "State:\tZ" in status.read_text():
                        break
                except FileNotFoundError:
                    break
                time.sleep(0.025)
            else:
                self.fail("background process continued running after the job exited")

    def test_headless_guard_terminates_disk_overrun(self):
        with (
            patch.object(runner, "_disk_guard", side_effect=runner.GhidraError("GHIDRA_PROJECT_DISK_LIMIT")),
            self.assertRaisesRegex(runner.GhidraError, "GHIDRA_PROJECT_DISK_LIMIT"),
        ):
            runner._headless([sys.executable, "-c", "import time; time.sleep(20)"], self.root, {}, 1024, 2)
        (self.root / "generated").write_bytes(b"0" * 2048)
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_PROJECT_DISK_LIMIT"):
            runner._disk_guard(self.root, maximum=1024)

    def test_linux_file_size_limit_stops_writes(self):
        code = "from pathlib import Path; Path('limited.bin').write_bytes(b'x' * 4096)"
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_PROCESS_FAILED"):
            runner._headless([str(runner._PRLIMIT), "--fsize=1024", "--", sys.executable, "-c", code],
                             self.root, {}, 4096, 2)
        self.assertEqual((self.root / "limited.bin").stat().st_size, 1024)

    def test_missing_compile_failure_and_oversized_export(self):
        target = self.root / "export.jsonl"
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_SCRIPT_COMPILE_FAILURE"):
            runner._export_bytes(target, 1024, b"Error: could not compile script")
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_INCOMPLETE_EXPORT"):
            runner._export_bytes(target, 1024, b"")
        target.write_bytes(b"0" * 2048)
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_EXPORT_LIMIT"):
            runner._export_bytes(target, 1024, b"")

    def test_symlink_or_linked_export_and_symlink_exporter_are_rejected(self):
        real = self.root / "real.jsonl"
        real.write_bytes(export())
        target = self.root / "export.jsonl"
        target.symlink_to(real)
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_INVALID_EXPORT"):
            runner._export_bytes(target, 4096, b"")
        with (
            patch.object(runner, "_EXPORTER", target),
            self.assertRaisesRegex(runner.GhidraError, "GHIDRA_UNTRUSTED_EXPORTER"),
        ):
            runner._stage_exporter(self.root / "reviewed.java")
        target.unlink()
        os.link(real, target)
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_INVALID_EXPORT"):
            runner._export_bytes(target, 4096, b"")

    def test_copy_verification_detects_mutation(self):
        target = self.root / "verified-input"
        target.write_bytes(DATA)
        target.chmod(0o400)
        runner._input_identity(target, len(DATA), DIGEST)
        target.chmod(stat.S_IRUSR | stat.S_IWUSR)
        target.write_bytes(bytes(len(DATA)))
        target.chmod(0o400)
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_COPY_INTEGRITY_MISMATCH"):
            runner._input_identity(target, len(DATA), DIGEST)

    def test_pipeline_rejects_unsupported_architecture_and_incomplete_export(self):
        for name in ("fixtures/manifest.schema.json", "schemas/analysis-v1.json"):
            dst = self.root / name
            dst.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / name, dst)
        target = self.root / "workspace/fixtures/inert.bin"
        target.parent.mkdir(parents=True)
        target.write_bytes(DATA)
        (target.parent / "manifest-part02.json").write_text(json.dumps({
            "schema_version": "1.0.0", "fixtures": [{
                "id": "part08-inert", "path": "workspace/fixtures/inert.bin", "expected_size": len(DATA),
                "expected_sha256": DIGEST, "format": "ELF64", "architecture": "x86_64", "platform": "linux",
                "authorization": {"kind": "self_authored", "reference": "inert contract bytes"},
                "source": {"path": "fixtures/src/inert.c", "sha256": "a" * 64},
                "build": {"compiler": "synthetic", "compiler_version": "test", "flags": [],
                          "expected_source_functions": []},
            }],
        }), encoding="utf-8")
        config = load_config(ROOT / "configs/default.toml")
        approved = ingest_fixture("part08-inert", repository=self.root, config=config)
        tool = runner.GhidraToolchain(self.root, self.root)
        with self.assertRaisesRegex(runner.GhidraError, "GHIDRA_UNSUPPORTED_FORMAT"):
            ghidra.analyze_snapshot(SimpleNamespace(declared_format="ELF64", declared_architecture="arm64"),
                                    repository=self.root, config=config, toolchain=tool)
        document = {"extensions": {"binarylab.disassembly": {"ranges": [], "capstone_version": "5.0.9"}}}
        with (
            patch.object(runner.GhidraToolchain, "validate"),
            patch.object(ghidra.disassembly, "analyze_snapshot", return_value=document),
            patch.object(ghidra, "run_export", return_value=(b'{"kind":"header"}\n', {})),
            self.assertRaisesRegex(runner.GhidraError, "GHIDRA_INCOMPLETE_EXPORT"),
        ):
            ghidra.analyze_snapshot(approved, repository=self.root, config=config, toolchain=tool)
        self.assertTrue(approved.snapshot_path.exists())
        with (
            patch.object(runner.GhidraToolchain, "validate"),
            patch.object(ghidra.disassembly, "analyze_snapshot", return_value=document),
            patch.object(ghidra, "run_export", side_effect=runner.GhidraError("GHIDRA_WORKER_TIMEOUT")),
            self.assertRaisesRegex(runner.GhidraError, "GHIDRA_WORKER_TIMEOUT"),
        ):
            ghidra.analyze_snapshot(approved, repository=self.root, config=config, toolchain=tool)
        self.assertEqual(os.stat(approved.snapshot_path).st_size, len(DATA))

        def replace_snapshot(*_args):
            replacement = approved.snapshot_path.with_suffix(".replacement")
            replacement.write_bytes(DATA)
            replacement.chmod(0o400)
            replacement.replace(approved.snapshot_path)
            return b"", {}

        with (
            patch.object(runner.GhidraToolchain, "validate"),
            patch.object(ghidra.disassembly, "analyze_snapshot", return_value=document),
            patch.object(ghidra, "run_export", side_effect=replace_snapshot),
            self.assertRaisesRegex(runner.GhidraError, "GHIDRA_SNAPSHOT_INTEGRITY_MISMATCH"),
        ):
            ghidra.analyze_snapshot(approved, repository=self.root, config=config, toolchain=tool)
