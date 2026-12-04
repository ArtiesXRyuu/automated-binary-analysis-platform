"""Regression probes for independent references and telemetry boundaries."""

import json
import os
import subprocess
import sys
import unittest
from contextvars import copy_context
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic
from unittest.mock import patch

import test_job_store as job_contracts

from scripts.benchmark import FAMILIES, VARIANTS, _build, aggregate
from scripts.benchmark_reference import evaluate, score
from src.binarylab import _job_guardian as guardian
from src.binarylab import _job_worker as worker
from src.binarylab._job_types import Code, JobError
from src.binarylab._job_workspace import consume_capture
from src.binarylab.job_store import JobStore
from src.binarylab.reporting import published

ROOT = Path(__file__).resolve().parents[2]


class BenchmarkReferenceTests(unittest.TestCase):
    def test_compiler_matrix_and_preserved_stripped_text(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("fixtures/src", "workspace/fixtures"):
                (root / name).mkdir(parents=True)
            rows = _build(root)
            self.assertEqual([(row["family"], row["variant"]) for row in rows],
                             [(family, variant) for family in FAMILIES for variant in VARIANTS])
            for family in FAMILIES:
                baseline, _, stripped, pe_debug, pe_optimized = [r for r in rows if r["family"] == family]
                self.assertEqual(stripped["ground_truth"]["reference_build"], baseline["id"])
                self.assertEqual(stripped["ground_truth"]["text_sha256"], baseline["ground_truth"]["text_sha256"])
                self.assertNotEqual(stripped["identity"]["sha256"], baseline["identity"]["sha256"])
                self.assertTrue(stripped["ground_truth"]["functions"])
                for row in (pe_debug, pe_optimized):
                    self.assertEqual(row["build_status"], "BLOCKED")
                    self.assertIsNone(row["identity"])
            self.assertEqual(len(json.loads((root / "workspace/fixtures/manifest-part02.json").read_bytes())
                                 ["fixtures"]), 15)

    def test_function_metrics_count_unexpected_in_scope_candidates(self):
        truth = {"text_va": 100, "text_size": 30, "address_space": "elf_link_va",
                 "functions": [101, 103], "ambiguous": [104], "cfg": None}
        observed = {"functions": [
            {"id": str(i), "status": status, "entry": {"space": space, "value": hex(i)}}
            for i, status, space in [(101, "COMPLETE", "elf_link_va"), (102, "PARTIAL", "elf_link_va"),
                                     (104, "COMPLETE", "elf_link_va"), (107, "UNKNOWN", "elf_link_va"),
                                     (201, "COMPLETE", "pe_rva")]
        ]}
        measured = evaluate(truth, observed)
        self.assertEqual(measured["functions"], {"tp": 1, "fp": 1, "fn": 1, "precision": 0.5,
                                                 "recall": 0.5, "f1": 0.5})
        self.assertEqual((measured["uncertain"], measured["outside"]), (2, 1))
        self.assertIsNone(score([], [])["f1"])

    def test_performance_does_not_invent_unexecuted_samples(self):
        runs = [{"kind": "cold", "wall_seconds": 3, "status": "PARTIAL", "peak_rss_bytes": 600},
                {"kind": "warm", "wall_seconds": 1, "status": "TIMEOUT", "peak_rss_bytes": None}]
        value = aggregate(runs)
        self.assertEqual((value["completed"], value["unexecuted"], value["timeout_rate"]), (2, 2, 0.5))
        self.assertEqual((value["median_warm_seconds"], value["peak_sampled_rss_bytes"]), (1, 600))
        self.assertIsNone(aggregate([])["timeout_rate"])


class QualitySecurityTests(unittest.TestCase):
    def test_guardian_reports_observed_rss_via_inherited_descriptor(self):
        source = """
import sys, time
from contextvars import copy_context
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from src.binarylab._job_guardian import supervise
sys.exit(supervise([sys.executable, '-c', 'import time; time.sleep(0.20)'], Path(sys.argv[2]),
                   float(sys.argv[3]), int(sys.argv[4]), metrics_fd=int(sys.argv[5])))
"""
        with TemporaryDirectory() as directory, TemporaryFile() as channel:
            work = Path(directory)
            (work / "scratch").mkdir()
            fd = channel.fileno()
            child = subprocess.run([sys.executable, "-c", source, str(ROOT), str(work), str(monotonic() + 4),
                                    str(os.getpid()), str(fd)], pass_fds=(fd,), capture_output=True,
                                   timeout=8, check=False)
            self.assertEqual(child.returncode, 0, child.stderr.decode())
            raw = channel.read()
            self.assertEqual(len(raw), 8)
            self.assertGreater(int.from_bytes(raw, "little"), 0)
            self.assertFalse((work / "supervisor.active").exists())

    def test_corrupt_capture_counter_fails_closed(self):
        with TemporaryFile() as channel:
            with self.assertRaisesRegex(JobError, Code.SUPERVISION_FAILED):
                consume_capture(channel.fileno(), 1)
            os.pwrite(channel.fileno(), (1).to_bytes(8, "little"), 0)
            with self.assertRaisesRegex(JobError, Code.LOG_LIMIT):
                consume_capture(channel.fileno(), 2)
            self.assertEqual(os.pread(channel.fileno(), 8, 0), (1).to_bytes(8, "little"))

    def test_guardian_workspace_rejects_redirection_and_limits(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            redirect = root / "outside"
            redirect.symlink_to(root.parent)
            with self.assertRaisesRegex(JobError, Code.SUPERVISION_FAILED):
                guardian._workspace_size(root, 4096)
            redirect.unlink()
            (root / "artifact").write_bytes(b"x" * 8192)
            with self.assertRaisesRegex(JobError, Code.WORKSPACE_LIMIT):
                guardian._workspace_size(root, 4096)
            with patch.object(guardian, "_MAX_ENTRIES", 0), self.assertRaisesRegex(JobError, Code.WORKSPACE_LIMIT):
                guardian._workspace_size(root, 16384)

    def test_worker_stages_only_validated_documents_and_sanitizes_engine_errors(self):
        fixture = job_contracts.JobStoreTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        run = fixture.submit()
        with fixture.store.worker_lease() as lease:
            claim = fixture.store.claim(lease, run_id=run)
            analysis, features = fixture.documents(lease, claim)
            record = fixture.store._descriptor(lease, claim)
        work = fixture.root / "staging-probe"
        work.mkdir()
        (work / "scratch").mkdir()
        (work / "request.json").write_text(json.dumps(
            {"repository": str(fixture.root), "record": record, "ghidra": str(work), "java": str(work)}
        ))
        with (patch.object(Path, "cwd", return_value=work), patch.object(worker.tempfile, "tempdir"),
              patch.object(worker.resource, "setrlimit"), patch.dict(os.environ, {"BINARYLAB_CAPTURE_FD": "4"}),
              patch.object(worker.call_graph, "analyze_snapshot") as analyze):
            for error, severity in ((ValueError("GHIDRA_TIMEOUT"), Code.JOB_TIMEOUT),
                                    (MemoryError(), Code.MEMORY_LIMIT)):
                analyze.side_effect = error
                self.assertEqual(copy_context().run(worker.main), guardian.exit_code(severity))
                self.assertFalse((work / "analysis.json").exists())
                self.assertFalse((work / "function-features.json").exists())
            analyze.side_effect = None
            analyze.return_value = json.loads(analysis)
            self.assertEqual(copy_context().run(worker.main), 0)
        self.assertEqual((work / "analysis.json").read_bytes(), analysis)
        self.assertEqual((work / "function-features.json").read_bytes(), features)

    def test_read_only_view_rejects_changed_index_and_verified_bundle(self):
        workspace = job_contracts.JobStoreTests()
        workspace.setUp()
        self.addCleanup(workspace.doCleanups)
        run = workspace.complete()
        store = JobStore(workspace.root, read_only=True)
        self.assertEqual(published(store, run).run["status"], "PARTIAL")
        with workspace.store.connection() as conn:
            conn.execute("DROP TRIGGER runs_no_delete")
        with self.assertRaisesRegex(JobError, Code.INCOMPATIBLE_DATABASE):
            JobStore(workspace.root, read_only=True)
