"""SQLite lifecycle and evidence publication with manifest-approved inert bytes."""

import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import test_call_graph as call_contract
import test_function_features as feature_contract

from src.binarylab import _job_evidence as bundle
from src.binarylab._job_types import Code, JobError
from src.binarylab.function_features import export_features
from src.binarylab.job_store import Claim, JobStore, verified_input


class JobStoreTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "fixtures").mkdir()
        (self.root / "fixtures/manifest.schema.json").write_bytes(
            (feature_contract.ROOT / "fixtures/manifest.schema.json").read_bytes())
        fixture = self.root / "workspace/fixtures/control"
        fixture.parent.mkdir(parents=True)
        self.data = call_contract.patched_bytes((0, b"\x90\x90\xc3"))
        fixture.write_bytes(self.data)
        fixture.with_name("manifest-part02.json").write_bytes(bundle.json_bytes({"schema_version": "1.0.0",
            "fixtures": [{"id": "job-control", "path": "workspace/fixtures/control", "expected_size": len(self.data),
                          "expected_sha256": hashlib.sha256(self.data).hexdigest(), "format": "ELF64",
                          "architecture": "x86_64", "platform": "linux",
                          "authorization": {"kind": "self_authored", "reference": "inert lifecycle contract"},
                          "source": {"path": "fixtures/src/control.c", "sha256": "a"*64}, "build": {
                              "compiler": "synthetic", "compiler_version": "test", "flags": [],
                              "expected_source_functions": []}}]}))
        self.store = JobStore(self.root)
        self.config = feature_contract.CONFIG

    def submit(self, *, config=None, retry_of=None):
        return self.store.submit("job-control", config or self.config, retry_of=retry_of)

    def documents(self, lease, claim):
        record = self.store._descriptor(lease, claim)
        with verified_input(self.root, record) as (snapshot, config):
            rows = [feature_contract.function([(0, 3)]), call_contract.block(0, call_contract.region(0, 3)),
                    call_contract.edge(0, "return", site=2)]
            ranges = [feature_contract.selected("first", 0, b"\x90\x90\xc3", [("nop", 1), ("nop", 1), ("ret", 1)])]
            analysis = bundle.json_bytes(feature_contract.analysis(snapshot, self.data, ranges, rows))
            return analysis, export_features(analysis, snapshot, repository=self.root, config=config)

    def complete(self):
        run_id = self.submit()
        with self.store.worker_lease() as lease:
            claim = self.store.claim(lease)
            self.assertEqual(claim.run_id, run_id)
            self.store.publish(lease, claim, *self.documents(lease, claim))
        return run_id

    def test_foreign_keys_and_invalid_transitions_on_independent_connections(self):
        run_id = self.submit()
        with self.store.connection() as first, self.store.connection() as second:
            for conn in (first, second):
                self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                    conn.execute("""INSERT INTO runs (run_id,binary_id,config_hash,config_json,fixture_id,
                                 snapshot_dev,snapshot_ino, status, created_utc)
                                 SELECT ?,?,config_hash,config_json,fixture_id,snapshot_dev,snapshot_ino,status,
                                 created_utc FROM runs WHERE run_id=?""",
                                 (str(uuid4()), "sha256:" + "f"*64, run_id))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "invalid job transition"):
                second.execute("UPDATE runs SET status='FAILED' WHERE run_id=?", (run_id,))

    def test_rejects_incompatible_schema_and_symlinked_index(self):
        with self.store.connection() as conn:
            conn.execute("DROP TRIGGER runs_no_delete")
        with self.assertRaisesRegex(JobError, Code.INCOMPATIBLE_DATABASE):
            JobStore(self.root)
        with self.store.connection() as conn:
            conn.execute("PRAGMA user_version=99")
        with self.assertRaisesRegex(JobError, Code.INCOMPATIBLE_DATABASE):
            JobStore(self.root)
        self.assertEqual(self.store.lookup(str(uuid4())), None)
        db = self.store.path / "index.sqlite3"
        db.rename(db.with_suffix(".original"))
        db.symlink_to(db.with_suffix(".original"))
        with self.assertRaisesRegex(JobError, Code.UNSAFE_STORE):
            JobStore(self.root)

    def race(self, runs):
        gate = threading.Barrier(2, timeout=10)
        finish = threading.Barrier(2, timeout=10)
        results = []

        def compete():
            worker = JobStore(self.root, max_active=2)
            with worker.worker_lease() as lease:
                gate.wait()
                claim = worker.claim(lease)
                finish.wait()
                return None if claim is None else claim.run_id

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(compete) for _ in range(2)]
            results = [f.result(timeout=15) for f in futures]
        self.assertEqual({run for run in results if run is not None}, set(runs))
        return results

    def test_two_independent_connections_claim_one_job_only_once(self):
        self.assertEqual(self.race([self.submit()]).count(None), 1)

    def test_two_independent_connections_select_two_distinct_jobs(self):
        config = self.config | {"limits": self.config["limits"] | {"workers": 2}}
        loaded = [self.submit(config=config), self.submit(config=config)]
        self.assertNotIn(None, self.race(loaded))

    def test_configured_single_worker_and_deterministic_queue_order(self):
        first, second = self.submit(), self.submit()
        workers = JobStore(self.root, max_active=2)
        with workers.worker_lease() as lease, workers.worker_lease() as other:
            claim = workers.claim(lease)
            self.assertEqual(claim.run_id, first)
            self.assertIsNone(workers.claim(other))
            workers.fail(lease, claim, Code.WORKER_FAILED)
            self.assertEqual(workers.claim(other).run_id, second)

    def test_claim_busy_and_transaction_rollback(self):
        run_id = self.submit()
        with self.store.worker_lease() as lease:
            with self.store._transaction(), self.assertRaisesRegex(JobError, Code.STORE_BUSY):
                self.store.claim(lease)
            original = self.store._transaction

            @contextmanager
            def abort():
                with original() as conn:
                    yield conn
                    raise RuntimeError("simulated claim rollback")

            with (patch.object(self.store, "_transaction", abort),
                  self.assertRaisesRegex(RuntimeError, "simulated claim rollback")):
                self.store.claim(lease)
            self.assertEqual(self.store.lookup(run_id)["status"], "QUEUED")
            self.assertEqual(self.store.claim(lease).run_id, run_id)

    def test_terminal_immutable_fencing_and_retry_identity(self):
        run_id = self.submit()
        with self.store.worker_lease() as lease:
            claim = self.store.claim(lease)
            wrong = Claim(run_id, "a"*32, claim.deadline)
            with self.assertRaisesRegex(JobError, Code.STALE_CLAIM):
                self.store.fail(lease, wrong, Code.WORKER_FAILED)
            terminal = self.store.fail(lease, claim, Code.WORKER_FAILED)
            with self.assertRaisesRegex(JobError, Code.STALE_CLAIM):
                self.store.fail(lease, claim, Code.WORKER_FAILED)
        with self.store.connection() as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM runs WHERE run_id=?", (run_id,))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE runs SET reason_code='FAILED_RECOVERED' WHERE run_id=?", (run_id,))
        retry = self.submit(retry_of=run_id)
        self.assertNotEqual(retry, run_id)
        self.assertEqual(self.store.lookup(retry)["retry_of"], run_id)
        self.assertEqual(self.store.lookup(run_id), terminal)

    def test_rejected_submission_has_no_binary_or_run_identity(self):
        rejected = self.store.submit("../unapproved", self.config)
        record = self.store.lookup(rejected)
        self.assertEqual(record["status"], "REJECTED")
        self.assertNotIn("binary_id", record)
        self.assertNotIn("run_id", record)
        with self.assertRaisesRegex(JobError, Code.RESULT_REJECTED):
            self.store.read_result(rejected)
        with self.store.connection() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM binaries").fetchone()[0], 0)

    def test_rejects_replaced_same_content_snapshot(self):
        run_id = self.submit()
        with self.store.worker_lease() as lease:
            claim = self.store.claim(lease)
            record = self.store._descriptor(lease, claim)
            with verified_input(self.root, record) as (snapshot, _):
                target = snapshot.snapshot_path
            replacement = target.with_suffix(".replacement")
            replacement.write_bytes(self.data)
            replacement.chmod(0o400)
            replacement.replace(target)
            with self.assertRaisesRegex(JobError, Code.SNAPSHOT_INVALID), verified_input(self.root, record):
                self.fail("replaced input was accepted")
            self.assertEqual(claim.run_id, run_id)

    def test_valid_bundle_hashes_and_foreign_key_check(self):
        run_id = self.complete()
        result = self.store.read_result(run_id)
        index = self.store.lookup(run_id)
        manifest = json.loads(result[bundle.MANIFEST])
        self.assertEqual(index["status"], "PARTIAL")
        self.assertEqual(index["result_hash"], bundle.digest(result[bundle.MANIFEST]))
        for artifact in manifest["artifacts"]:
            self.assertEqual(artifact["sha256"], bundle.digest(result[artifact["name"]]))
        self.assertEqual(self.store.reconcile()["quarantined"], 0)
        with self.store.connection() as conn:
            self.assertIsNone(conn.execute("PRAGMA foreign_key_check").fetchone())

    def test_rejects_invalid_contract_oversize_and_expired_publication(self):
        run_id = self.submit()
        with self.store.worker_lease() as lease:
            claim = self.store.claim(lease)
            analysis, result = self.documents(lease, claim)
            with self.assertRaisesRegex(JobError, Code.INVALID_EVIDENCE):
                self.store.publish(lease, claim, b"{", result)
            with self.assertRaisesRegex(JobError, Code.INVALID_EVIDENCE):
                self.store.publish(lease, claim, analysis, b"{}")
            with patch.object(bundle, "result_budget", return_value=100), self.assertRaisesRegex(JobError, Code.EXPORT_LIMIT):
                self.store.publish(lease, claim, analysis, result)
            with patch("src.binarylab.job_store.monotonic", return_value=claim.deadline + 1), (
                self.assertRaisesRegex(JobError, Code.JOB_TIMEOUT)
            ):
                self.store.publish(lease, claim, analysis, result)
            result = self.store.fail(lease, claim, Code.JOB_TIMEOUT)
            self.assertIsNone(result["result_hash"])
        with self.assertRaisesRegex(JobError, Code.RESULT_TIMEOUT):
            self.store.read_result(run_id)

    def test_rejects_symlink_traversal_and_modified_artifacts(self):
        run_id = self.complete()
        result = self.store.path / "results" / run_id
        artifact = result / bundle.ANALYSIS
        contents = artifact.read_bytes()
        artifact.chmod(0o600)
        artifact.write_bytes(contents[:-1] + b" ")
        artifact.chmod(0o400)
        with self.assertRaisesRegex(JobError, Code.RESULT_CORRUPT):
            self.store.read_result(run_id)
        result.chmod(0o700)
        artifact.unlink()
        artifact.symlink_to(result / bundle.FEATURES)
        result.chmod(0o500)
        with self.assertRaisesRegex(JobError, Code.RESULT_CORRUPT):
            self.store.read_result(run_id)
        with self.assertRaisesRegex(JobError, Code.INVALID_RUN_ID):
            self.store.read_result("../not-a-run")

    def test_rename_before_commit_is_invisible_and_reconciled(self):
        run_id = self.submit()
        with self.store.worker_lease() as lease:
            claim = self.store.claim(lease)
            original = bundle.rename_new

            def after_rename(*args):
                original(*args)
                with self.assertRaisesRegex(JobError, Code.RESULT_UNAVAILABLE):
                    self.store.read_result(run_id)
                raise OSError("simulated failure between rename and commit")

            with (patch.object(bundle, "rename_new", after_rename), self.assertRaises(OSError)):
                self.store.publish(lease, claim, *self.documents(lease, claim))
            self.assertEqual(self.store.lookup(run_id)["status"], "RUNNING")
            self.assertTrue((self.store.path / "results" / run_id).exists())
            with self.assertRaisesRegex(JobError, Code.STORE_BUSY):
                self.store.reconcile()
        self.assertEqual(self.store.reconcile(), {"recovered": 1, "quarantined": 1, "cleanup_unconfirmed": 0})
        self.assertEqual(self.store.lookup(run_id)["reason_code"], "FAILED_RECOVERED")
        self.assertEqual(len(list((self.store.path / "quarantine").iterdir())), 1)
        self.assertEqual(self.store.reconcile(), {"recovered": 0, "quarantined": 0, "cleanup_unconfirmed": 0})
        new = self.submit(retry_of=run_id)
        self.assertNotEqual(new, run_id)

    def test_recovery_preserves_unconfirmed_cleanup_and_quarantines_orphan_staging(self):
        run_id = self.submit()
        next_id = self.submit()
        with self.store.worker_lease() as lease:
            claim = self.store.claim(lease)
            self.assertEqual(claim.run_id, run_id)
        work = self.store.path / "staging" / ("work-" + run_id)
        work.mkdir(mode=0o700)
        marker = work / "supervisor.active"
        marker.write_text("unconfirmed")
        (self.store.path / "staging" / "uncommitted").mkdir(mode=0o700)
        self.assertEqual(self.store.reconcile(), {"recovered": 0, "quarantined": 1, "cleanup_unconfirmed": 1})
        self.assertEqual(self.store.lookup(run_id)["status"], "RUNNING")
        with self.store.worker_lease() as lease:
            self.assertIsNone(self.store.claim(lease))
            with self.assertRaisesRegex(JobError, Code.SUPERVISION_FAILED):
                self.store.fail(lease, claim, Code.JOB_TIMEOUT)
        marker.unlink()
        self.assertEqual(self.store.reconcile(), {"recovered": 1, "quarantined": 1, "cleanup_unconfirmed": 0})
        with self.store.worker_lease() as lease:
            self.assertEqual(self.store.claim(lease).run_id, next_id)

    def test_corrupt_committed_bundle_keeps_terminal_row_in_quarantine(self):
        run_id = self.complete()
        state = self.store.lookup(run_id)
        result = self.store.path / "results" / run_id
        artifact = result / bundle.MANIFEST
        artifact.chmod(0o600)
        artifact.write_bytes(b"{}")
        artifact.chmod(0o400)
        self.assertEqual(self.store.reconcile()["quarantined"], 1)
        self.assertEqual(state, self.store.lookup(run_id))
        with self.assertRaisesRegex(JobError, Code.RESULT_CORRUPT):
            self.store.read_result(run_id)

    def test_reconciliation_after_quarantine_rename_rolls_forward_safely(self):
        run_id = self.submit()
        with self.store.worker_lease() as lease:
            self.assertEqual(self.store.claim(lease).run_id, run_id)
        (self.store.path / "results" / run_id).mkdir(mode=0o700)
        original = bundle.quarantine_entry

        def interrupt(*args):
            original(*args)
            raise OSError("simulated reconciliation interruption")

        with patch.object(bundle, "quarantine_entry", interrupt), self.assertRaises(OSError):
            self.store.reconcile()
        self.assertEqual(self.store.lookup(run_id)["status"], "RUNNING")
        self.assertEqual(len(list((self.store.path / "quarantine").iterdir())), 1)
        self.assertEqual(self.store.reconcile(), {"recovered": 1, "quarantined": 0, "cleanup_unconfirmed": 0})
        self.assertEqual(self.store.lookup(run_id)["reason_code"], "FAILED_RECOVERED")

    def test_abrupt_exit_after_claim_revokes_owner_before_retry(self):
        run_id = self.submit()
        script = """
import os, signal, sys
from pathlib import Path
from src.binarylab.job_store import JobStore
store = JobStore(Path(sys.argv[1]))
with store.worker_lease() as lease:
    claim = store.claim(lease)
    print(claim.run_id, claim.token, claim.deadline, flush=True)
    os.kill(os.getpid(), signal.SIGKILL)
"""
        process = subprocess.run([sys.executable, "-c", script, str(self.root)], cwd=feature_contract.ROOT,
                                 check=False, capture_output=True, text=True, timeout=10)
        self.assertEqual(process.returncode, -signal.SIGKILL, process.stderr)
        claimed, token, deadline = process.stdout.split()
        self.assertEqual(claimed, run_id)
        self.assertEqual(self.store.lookup(run_id)["status"], "RUNNING")
        self.assertEqual(self.store.reconcile()["recovered"], 1)
        with self.store.worker_lease() as lease, self.assertRaisesRegex(JobError, Code.STALE_CLAIM):
            self.store.publish(lease, Claim(run_id, token, float(deadline)), b"{}", b"{}")
        terminal = self.store.lookup(run_id)
        retry = self.submit(retry_of=run_id)
        self.assertNotEqual(run_id, retry)
        self.assertEqual(self.store.lookup(retry)["retry_of"], run_id)
        self.assertEqual(self.store.lookup(run_id), terminal)

    def test_staging_write_failure_is_retained_for_quarantine(self):
        self.submit()
        original = bundle.write_new

        def interrupt(parent, name, content):
            if name == bundle.FEATURES:
                raise OSError("simulated staging interruption")
            original(parent, name, content)

        with self.store.worker_lease() as lease:
            claim = self.store.claim(lease)
            with patch.object(bundle, "write_new", interrupt), self.assertRaises(OSError):
                self.store.publish(lease, claim, *self.documents(lease, claim))
            with self.assertRaisesRegex(JobError, Code.RESULT_UNAVAILABLE):
                self.store.read_result(claim.run_id)
        self.assertEqual(self.store.reconcile(), {"recovered": 1, "quarantined": 1, "cleanup_unconfirmed": 0})
        saved, = (self.store.path / "quarantine").iterdir()
        self.assertEqual({entry.name for entry in saved.iterdir()}, {bundle.ANALYSIS})

    def test_interruption_after_commit_preserves_terminal_result(self):
        run_id = self.submit()
        with self.store.worker_lease() as lease:
            claim = self.store.claim(lease)
            documents = self.documents(lease, claim)
            with (patch.object(self.store, "lookup", side_effect=OSError("simulated post-commit interruption")),
                  self.assertRaises(OSError)):
                self.store.publish(lease, claim, *documents)
        reopened = JobStore(self.root)
        terminal = reopened.lookup(run_id)
        self.assertEqual(terminal["status"], "PARTIAL")
        self.assertEqual(reopened.reconcile(), {"recovered": 0, "quarantined": 0, "cleanup_unconfirmed": 0})
        published = reopened.read_result(run_id)
        self.assertEqual((published[bundle.ANALYSIS], published[bundle.FEATURES]), documents)
        self.assertEqual(reopened.lookup(run_id), terminal)

    def test_deadline_expiring_during_terminal_update_rolls_back(self):
        run_id = self.submit()
        original = self.store._transaction

        @contextmanager
        def advance_during_update():
            with original() as conn:
                def advance(statement):
                    if statement.startswith("UPDATE runs SET status="):
                        clock.return_value = claim.deadline

                conn.set_trace_callback(advance)
                yield conn

        with self.store.worker_lease() as lease:
            claim = self.store.claim(lease)
            documents = self.documents(lease, claim)
            with (patch("src.binarylab.job_store.monotonic", return_value=claim.deadline - 1) as clock,
                  patch.object(self.store, "_transaction", advance_during_update),
                  self.assertRaisesRegex(JobError, Code.JOB_TIMEOUT)):
                self.store.publish(lease, claim, *documents)
            self.assertEqual(self.store.lookup(run_id)["status"], "RUNNING")
            self.assertTrue((self.store.path / "results" / run_id).is_dir())
            self.store.fail(lease, claim, Code.JOB_TIMEOUT)
        with self.assertRaisesRegex(JobError, Code.RESULT_TIMEOUT):
            self.store.read_result(run_id)
        self.assertEqual(self.store.reconcile()["quarantined"], 1)

    def test_reader_rejects_missing_unexpected_linked_or_modified_files(self):
        for change in ("directory", "manifest", "unexpected", "hardlink", "features"):
            with self.subTest(change=change):
                run_id = self.complete()
                result = self.store.path / "results" / run_id
                result.chmod(0o700)
                if change == "directory":
                    result.rename(self.store.path / "quarantine" / ("test-" + run_id))
                else:
                    if change == "manifest":
                        (result / bundle.MANIFEST).unlink()
                    elif change == "unexpected":
                        (result / "unexpected.json").touch()
                    elif change == "hardlink":
                        os.link(result / bundle.ANALYSIS, self.root / "linked")
                    else:
                        feature = result / bundle.FEATURES
                        feature.chmod(0o600)
                        feature.write_bytes(b"{}")
                        feature.chmod(0o400)
                    result.chmod(0o500)
                with self.assertRaisesRegex(JobError, Code.RESULT_CORRUPT):
                    self.store.read_result(run_id)

    def test_reader_checks_payload_digest_even_with_matching_artifact_hashes(self):
        run_id = self.submit()
        original = bundle.publish_bundle

        def corrupt_payload(root, record, analysis, features, elapsed):
            feature = json.loads(features)
            feature["payload_sha256"] = "0" * 64
            return original(root, record, analysis, bundle.json_bytes(feature), elapsed)

        with self.store.worker_lease() as lease:
            claim = self.store.claim(lease)
            with patch.object(bundle, "publish_bundle", corrupt_payload):
                self.store.publish(lease, claim, *self.documents(lease, claim))
        with self.assertRaisesRegex(JobError, Code.RESULT_CORRUPT):
            self.store.read_result(run_id)
