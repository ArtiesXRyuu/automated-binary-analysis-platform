"""Exercise the installed CLI and loopback service against approved ELF inputs."""

import argparse
import hashlib
import http.client
import json
import os
import re
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient

from scripts.verify_call_graph import _build_control
from scripts.verify_elf_metadata import FIXTURES, ROOT
from src.binarylab.config import load_config
from src.binarylab.job_store import JobStore, verified_input
from src.binarylab.local_api import create_app


def _run(command, root, expected, *, timeout=310):
    result = subprocess.run(command, cwd=root, capture_output=True, timeout=timeout, check=False)
    if result.returncode != expected:
        raise RuntimeError(f"unexpected CLI exit {result.returncode} for {command[1]}: {result.stderr[:160]!r}")
    return result.stdout, result.stderr


def _exports(cli, root, output, fixture, references, identities=None):
    raw, diagnostic = _run([cli, "analyze", "--fixture-id", fixture, "--profile", "full"], root, 5)
    assert not diagnostic
    run = json.loads(raw)
    assert run["status"] == "PARTIAL" and run["fixture_id"] == fixture
    run_id = run["run_id"]
    store = JobStore(root, read_only=True)
    row = store.lookup(run_id)
    artifacts = store.read_result(run_id)
    summaries = {}
    with verified_input(root, row) as (snapshot, _):
        pin = snapshot.snapshot_path.stat()
        for command, form in (("export", "json"), ("report", "html")):
            raw, diagnostic = _run([cli, command, "--run-id", run_id, "--format", form], root, 0)
            sha = hashlib.sha256(raw).hexdigest()
            assert diagnostic == f"binarylab: SHA256={sha}\n".encode("ascii")
            (output / f"{fixture}.{form}").write_bytes(raw)
            summaries[form] = {"size_bytes": len(raw), "sha256": sha}
            if form == "json":
                export = json.loads(raw)
                assert export["run"] == run and export["manifest"] == json.loads(artifacts["manifest.json"])
                assert export["analysis"] == json.loads(artifacts["analysis.json"])
                assert export["function_features"] == json.loads(artifacts["function-features.json"])
                payload = export["function_features"]["payload_sha256"]
                same_identity = identities is None or (
                    run["binary_id"], run["config_hash"]) == identities[fixture]
                if same_identity:
                    assert payload == references[fixture]
            else:
                assert run_id.encode("ascii") in raw and b"Content-Security-Policy" in raw
        with verified_input(root, row):
            assert os.path.samestat(pin, snapshot.snapshot_path.stat())
    return {"fixture": fixture, "run_id": run_id, "status": "PARTIAL", "exit": 5,
            "exports": summaries, "manifest_sha256": run["result_hash"], "payload_sha256": payload,
            "binary_id": run["binary_id"], "config_sha256": run["config_hash"],
            "historical_payload_verified": same_identity}


def _socket_bind(pid: int) -> str:
    handles = {path.readlink().name[8:-1] for path in Path(f"/proc/{pid}/fd").iterdir()
               if path.is_symlink() and path.readlink().name.startswith("socket:[")}
    with Path(f"/proc/{pid}/net/tcp").open() as source:
        rows = [line.split() for line in source.readlines()[1:]]
    listening = [line[1] for line in rows if line[3] == "0A" and line[9] in handles]
    assert listening == ["0100007F:223D"]
    return "127.0.0.1:8765"


def _http(path, *, method="GET", headers=None):
    client = http.client.HTTPConnection("127.0.0.1", 8765, timeout=2)
    try:
        client.request(method, path, headers=headers or {})
        response = client.getresponse()
        return response.status, response.read()
    finally:
        client.close()


def _smoke(cli, root, jobs):
    with TestClient(create_app(root), base_url="http://127.0.0.1:8765") as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/v1/runs/invalid").status_code == 422
        for job in jobs:
            response = client.get("/v1/runs/" + job["run_id"])
            assert response.status_code == 200 and response.json()["run"]["status"] == "PARTIAL"
    with subprocess.Popen([cli, "serve"], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
        try:
            for _ in range(50):
                if server.poll() is not None:
                    raise RuntimeError("loopback server exited early")
                try:
                    if _http("/healthz")[0] == 200:
                        break
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("loopback server did not become ready")
            bound = _socket_bind(server.pid)
            assert _http("/v1/runs/not-a-run")[0] == 422
            assert _http("/v1/runs/00000000-0000-4000-8000-000000000000")[0] == 404
            assert _http("/healthz", headers={"Host": "unexpected.invalid"})[0] == 400
            assert _http("/v1/runs", method="POST")[0] == 405
            for job in jobs:
                path = "/v1/runs/" + job["run_id"]
                status, data = _http(path)
                assert status == 200 and json.loads(data)["feature_payload_sha256"] == job["payload_sha256"]
                status, raw = _http("/runs/" + job["run_id"])
                assert status == 200 and hashlib.sha256(raw).hexdigest() == job["exports"]["html"]["sha256"]
                job["api_status"] = 200
        finally:
            server.terminate()
            try:
                _, diagnostic = server.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.communicate()
                raise
        assert server.returncode in {0, -signal.SIGTERM} and not diagnostic
    try:
        _http("/healthz")
    except ConnectionRefusedError:
        return bound
    raise RuntimeError("loopback port remained open after shutdown")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--rebuilt-fixtures", action="store_true", help="Compare payloads only for matching binary identities")
    args = parser.parse_args()
    cli = str(args.cli.resolve())
    output = ROOT / "workspace/part13"
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix="campaign-", dir=output))
    development = (ROOT / "docs/development/part-11.md").read_text(encoding="utf-8")
    references = dict(re.findall(r"^\| ([\w-]+) \| `([0-9a-f]{64})` \|$", development, re.MULTILINE))
    identities = None
    if args.rebuilt_fixtures:
        accepted = (ROOT / "docs/development/part-12.md").read_text(encoding="utf-8")
        builds = dict(re.findall(
            r"^### ([\w-]+)\n\n- Run UUID: [^\n]+\n- Binary identity: `(sha256:[0-9a-f]{64})`",
            accepted, re.MULTILINE,
        ))
        benchmark = (ROOT / "docs/development/part-14.md").read_text(encoding="utf-8")
        config = re.search(r"Effective configuration SHA-256 was `([0-9a-f]{64})`", benchmark)
        if config is None:
            raise RuntimeError("historical configuration identity is unavailable")
        identities = {fixture: (identity, config[1]) for fixture, identity in builds.items()}
    _run([cli, "doctor"], ROOT, 0)
    jobs = [_exports(cli, ROOT, output, fixture, references, identities) for fixture in FIXTURES]
    control = output / "control"
    control.mkdir(mode=0o700)
    manifest = _build_control(control, load_config(ROOT / "configs/default.toml"), output / "control-build.json")
    jobs.append(_exports(cli, control, output, "call-graph-elf-control", references, identities))
    binds = [_smoke(cli, ROOT, jobs[:3]), _smoke(cli, control, jobs[3:])]
    result = {"jobs": jobs, "binds": binds, "control_manifest": manifest, "output": str(output.relative_to(ROOT))}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
