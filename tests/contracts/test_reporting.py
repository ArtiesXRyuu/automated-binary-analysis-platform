"""Reporting contract checks using inert synthetic evidence and loopback ASGI tests."""

import hashlib
import io
import json
import os
import sqlite3
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

import test_job_store as job_tests
from fastapi.testclient import TestClient

from src.binarylab import cli
from src.binarylab._job_types import Code, JobError
from src.binarylab.job_store import JobStore
from src.binarylab.local_api import create_app, serve
from src.binarylab.reporting import (
    ReportError,
    html_export,
    json_export,
    list_runs,
    published,
)


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = job_tests.JobStoreTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.store = self.fixture.store

    def client(self):
        return TestClient(create_app(self.root), base_url="http://127.0.0.1:8765")

    def invoke(self, *args):
        output = io.BytesIO()
        diagnostic = io.StringIO()
        with (patch.object(Path, "cwd", return_value=self.root),
              redirect_stdout(io.TextIOWrapper(output, encoding="utf-8", write_through=True)),
              redirect_stderr(diagnostic)):
            try:
                result = cli.main(args)
            except SystemExit as error:
                result = error.code
            return result, output.getvalue(), diagnostic.getvalue()

    def test_cli_invalid_and_missing_prerequisite_diagnostics_are_fixed(self):
        self.assertEqual(self.invoke("unknown-test-value"), (2, b"", "binarylab: INVALID_COMMAND\n"))
        self.assertEqual(self.invoke("show", "--run-id", "../not-a-run")[0], 2)
        with patch.dict(os.environ, {"BINARYLAB_GHIDRA_HOME": "", "BINARYLAB_JAVA_HOME": ""}):
            result = self.invoke("doctor")
        self.assertEqual(result, (4, b"", "binarylab: ENVIRONMENT_UNAVAILABLE\n"))

    def test_doctor_does_not_launch_analysis(self):
        with (patch.object(cli, "_toolchain"), patch.object(cli, "run_next") as worker,
              patch.object(JobStore, "submit") as submit):
            code, output, diagnostic = self.invoke("doctor")
        self.assertEqual((code, diagnostic), (0, ""))
        self.assertEqual(json.loads(output)["approved_fixtures"], 1)
        worker.assert_not_called()
        submit.assert_not_called()

    def test_cli_rejected_input_and_approved_fixture_projection(self):
        code, raw, diagnostic = self.invoke("fixtures", "list")
        self.assertEqual((code, diagnostic), (0, ""))
        self.assertEqual(json.loads(raw)["fixtures"][0]["fixture_id"], "job-control")
        self.assertNotIn(b"workspace/", raw)
        with patch.object(cli, "_toolchain"):
            code, raw, diagnostic = self.invoke("analyze", "--fixture-id", "unapproved")
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(raw)["status"], "REJECTED")
        self.assertNotIn("binary_id", json.loads(raw))
        self.assertEqual(diagnostic, "binarylab: APPROVAL_REJECTED\n")

    def test_targeted_analysis_preserves_older_queued_runs_and_uses_real_claim(self):
        old = self.fixture.submit()

        def synthetic_worker(store, *, run_id, toolchain):
            self.assertNotEqual(run_id, old)
            with store.worker_lease() as lease, patch.object(self.fixture, "store", store):
                claim = store.claim(lease, run_id=run_id)
                return store.publish(lease, claim, *self.fixture.documents(lease, claim))

        with patch.object(cli, "_toolchain"), patch.object(cli, "run_next", side_effect=synthetic_worker):
            code, raw, diagnostic = self.invoke("analyze", "--fixture-id", "job-control", "--profile", "full")
        self.assertEqual((code, diagnostic), (5, ""))
        self.assertEqual(json.loads(raw)["status"], "PARTIAL")
        self.assertEqual(self.store.lookup(old)["status"], "QUEUED")
        run_id = json.loads(raw)["run_id"]
        self.assertEqual(self.invoke("show", "--run-id", run_id)[0], 0)

    def test_reader_rejects_queue_observation_before_loading_artifacts(self):
        run_id = self.fixture.submit()
        with (patch.object(self.store, "read_result") as read,
              self.assertRaisesRegex(JobError, Code.RESULT_UNAVAILABLE)):
            published(self.store, run_id)
        read.assert_not_called()

    def test_pending_and_terminal_failures_do_not_return_a_cli_result(self):
        for failure in (Code.JOB_TIMEOUT, Code.WORKER_FAILED):
            run_id = self.fixture.submit()
            with self.subTest(failure=failure), self.store.worker_lease() as lease:
                claim = self.store.claim(lease, run_id=run_id)
                self.store.fail(lease, claim, failure)
                code, output, diagnostic = self.invoke("export", "--run-id", run_id, "--format", "json")
                self.assertEqual((code, output), (6, b""))
                self.assertIn("RESULT_", diagnostic)

    def test_read_only_store_and_paginated_public_projection(self):
        first = self.fixture.submit()
        second = self.fixture.submit()
        rejected = self.store.submit("unknown", self.fixture.config)
        viewer = JobStore(self.root, read_only=True)
        with viewer.connection() as connection, self.assertRaises(sqlite3.OperationalError):
            connection.execute("DELETE FROM submissions_rejected")
        pages = [list_runs(viewer, limit=1, offset=n) for n in range(3)]
        self.assertEqual(pages[0]["runs"][0]["submission_id"], rejected)
        self.assertEqual([pages[1]["runs"][0]["run_id"], pages[2]["runs"][0]["run_id"]], [second, first])
        self.assertEqual([page["next_offset"] for page in pages], [1, 2, None])
        for data in pages:
            self.assertFalse({"token", "snapshot_ino", "snapshot_dev", "config_json"} & data["runs"][0].keys())
        for bad in (0, 101, True):
            with self.assertRaises(ReportError):
                list_runs(viewer, bad)
        with self.assertRaises(ReportError):
            list_runs(viewer, offset=10_001)

    def test_health_invalid_unknown_and_verified_partial(self):
        run_id = self.fixture.complete()
        with self.client() as client:
            self.assertEqual(client.get("/healthz").json(), {"status": "ok"})
            for bad in ("not-a-uuid", run_id.upper(), str(uuid4()).replace("-", "")):
                self.assertEqual(client.get("/v1/runs/" + bad).status_code, 422)
            self.assertEqual(client.get("/v1/runs/" + str(uuid4())).status_code, 404)
            response = client.get("/v1/runs/" + run_id)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["run"]["status"], "PARTIAL")
            self.assertEqual(response.json()["run"]["result_hash"], self.store.lookup(run_id)["result_hash"])
            self.assertNotIn("config_json", response.text)
            self.assertEqual(client.get("/v1/runs?offset=-1").status_code, 422)
            self.assertEqual(client.get("/v1/runs?limit=1&limit=2").status_code, 422)

    def test_serve_startup_is_read_only_and_paths_and_hosts_are_excluded(self):
        with TemporaryDirectory() as loc:
            root = Path(loc)
            with TestClient(create_app(root), base_url="http://127.0.0.1:8765") as client:
                self.assertEqual(client.get("/healthz").status_code, 200)
                self.assertEqual(client.get("/v1/runs").status_code, 503)
                self.assertEqual(client.get("/healthz", headers={"Host": "unexpected.invalid"}).status_code, 400)
                self.assertEqual(client.get("/healthz", headers=[("Host", "127.0.0.1"), ("Host", "other")]).status_code,
                                 400)
                self.assertEqual(client.get("/healthz?file=ignored").status_code, 422)
                self.assertEqual(client.post("/v1/runs").status_code, 405)
                for path in ("/docs", "/redoc", "/openapi.json", "/fixtures/example", "/v1/files/foo"):
                    self.assertEqual(client.get(path).status_code, 404)
            self.assertFalse((root / "workspace").exists())
        for host in ("0.0.0.0", "::1", "127.0.0.2", "localhost"):
            with self.assertRaisesRegex(ReportError, "INVALID_BIND"):
                serve(self.root, host, 8765)

    def test_api_failed_timeout_rejected_corrupt_and_uncommitted_evidence(self):
        endpoints = {}
        for failure in (Code.WORKER_FAILED, Code.JOB_TIMEOUT):
            run_id = self.fixture.submit()
            with self.store.worker_lease() as lease:
                self.store.fail(lease, self.store.claim(lease, run_id=run_id), failure)
            endpoints[run_id] = 410
        rejected = self.store.submit("unknown", self.fixture.config)
        endpoints[rejected] = 410
        corrupt = self.fixture.complete()
        uncommitted = self.fixture.submit()
        with self.store.worker_lease() as lease:
            self.store.claim(lease, run_id=uncommitted)
        orphan = str(uuid4())
        for name in (uncommitted, orphan):
            (self.store.path / "results" / name).mkdir()
        path = self.store.path / "results" / corrupt / "manifest.json"
        path.chmod(0o600)
        path.write_bytes(b"{}")
        path.chmod(0o400)
        endpoints.update({uncommitted: 409, orphan: 404, corrupt: 409})
        with self.client() as client:
            for run_id, status in endpoints.items():
                with self.subTest(run_id=run_id):
                    self.assertEqual(client.get("/v1/runs/" + run_id).status_code, status)

    def test_export_schema_hashes_and_output_budget(self):
        run_id = self.fixture.complete()
        original = published(self.store, run_id)
        for command, form, exporter in (("export", "json", json_export), ("report", "html", html_export)):
            code, raw, diagnostic = self.invoke(command, "--run-id", run_id, "--format", form)
            self.assertEqual(code, 0)
            self.assertEqual(raw, exporter(original))
            self.assertEqual(diagnostic, "binarylab: SHA256=" + hashlib.sha256(raw).hexdigest() + "\n")
            with self.assertRaisesRegex(JobError, Code.EXPORT_LIMIT):
                exporter(replace(original, budget=1))
        bundle = json.loads(json_export(original))
        self.assertEqual(bundle["analysis"], original.analysis)
        self.assertEqual(bundle["function_features"], original.features)
        with self.assertRaisesRegex(JobError, Code.RESULT_CORRUPT):
            json_export(replace(original, analysis={}))

    def test_html_escapes_text_with_offline_policy_and_shared_graph_limit(self):
        run_id = self.fixture.complete()
        result = published(self.store, run_id)
        marker = '<mark data-note="sample">{{ 9 }}</mark>\u0001'
        analysis = result.analysis | {"sections": [{"name": marker}] * 40}
        first = analysis["cfgs"][0]
        analysis["cfgs"] = [first | {"blocks": first["blocks"] * 201}]
        rendered = html_export(replace(result, analysis=analysis))
        self.assertNotIn(b"<mark", rendered)
        self.assertIn(b"&lt;mark", rendered)
        self.assertIn(b"{{ 9 }}", rendered)
        self.assertIn(b"\\u0001", rendered)
        self.assertIn(b"Showing 25 of 40 records", rendered)
        self.assertEqual(rendered.count(b'class="graph-node"'), 200)
        self.assertNotIn(b"<script", rendered)
        self.assertNotIn(b"https://", rendered)
        self.assertIn(b"default-src &#39;none&#39;", rendered)
        with self.client() as client:
            response = client.get("/runs/" + run_id)
            self.assertIn("default-src 'self'", response.headers["content-security-policy"])
            self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
            self.assertNotIn("unsafe-inline", response.headers["content-security-policy"])
            self.assertEqual(response.headers["x-content-sha256"], hashlib.sha256(response.content).hexdigest())
