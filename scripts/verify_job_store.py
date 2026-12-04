"""Run approved static ELF jobs through supervision, SQLite and result retrieval."""

import argparse
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import patch

from scripts.verify_call_graph import _build_control
from scripts.verify_elf_metadata import FIXTURES, ROOT
from src.binarylab import _job_evidence as evidence_io
from src.binarylab._job_types import Code, JobError
from src.binarylab.adapters.ghidra_process import GhidraToolchain
from src.binarylab.config import load_config
from src.binarylab.function_features import read_features
from src.binarylab.job_store import JobStore, verified_input
from src.binarylab.job_worker import run_next


def _run(store, run_id, tools):
    queued = store.lookup(run_id)
    if queued["status"] != "QUEUED":
        raise RuntimeError("expected queued job")
    seen = ["QUEUED"]
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(run_next, store, toolchain=tools)
        while not future.done():
            if store.lookup(run_id)["status"] == "RUNNING" and seen[-1] != "RUNNING":
                seen.append("RUNNING")
            time.sleep(0.01)
        complete = future.result()
    if complete["run_id"] != run_id or "RUNNING" not in seen:
        raise RuntimeError("job transition mismatch")
    return complete, [*seen, complete["status"]]


def _approved(store, run_id, tools):
    before = store.lookup(run_id)
    with verified_input(store.repository, before) as (snapshot, config):
        original = snapshot.snapshot_path.stat()
        result, transitions = _run(store, run_id, tools)
        with verified_input(store.repository, before):
            if not os.path.samestat(original, snapshot.snapshot_path.stat()):
                raise RuntimeError("snapshot inode changed")
    if result["status"] != "PARTIAL":
        raise RuntimeError(result["reason_code"] or "expected PARTIAL result")
    bundle = store.read_result(run_id)
    manifest = json.loads(bundle[evidence_io.MANIFEST])
    features = read_features(bundle[evidence_io.FEATURES])
    if sum(map(len, bundle.values())) > config["limits"]["report_bytes"]:
        raise RuntimeError("aggregate export overflow")
    for artifact in manifest["artifacts"]:
        if evidence_io.digest(bundle[artifact["name"]]) != artifact["sha256"]:
            raise RuntimeError("artifact digest mismatch")
    with store.connection() as conn:
        if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("foreign key violation")
    finished = datetime.fromisoformat(result["completed_utc"])
    claimed = datetime.fromisoformat(result["claimed_utc"])
    return {"run_id": run_id, "fixture": result["fixture_id"], "binary_id": result["binary_id"],
            "input_size": result["size_bytes"], "transitions": transitions, "elapsed_ms": manifest["elapsed_ms"],
            "claim_to_terminal_ms": int((finished - claimed).total_seconds() * 1000),
            "combined_bytes": sum(map(len, bundle.values())), "artifacts": manifest["artifacts"],
            "manifest_sha256": result["result_hash"], "payload_sha256": features["payload_sha256"],
            "limits": config["limits"], "retry_of": result["retry_of"]}


def _failure(store, run_id, tools, status, reason, result_error):
    result, transitions = _run(store, run_id, tools)
    if (result["status"], result["reason_code"], result["result_hash"]) != (status, reason, None):
        raise RuntimeError(f"incorrect fault result: {result['status']} {result['reason_code']}")
    try:
        store.read_result(run_id)
    except JobError as error:
        if error.code != result_error:
            raise
    else:
        raise RuntimeError("unexpected published result")
    return {"run_id": run_id, "transitions": transitions, "reason": reason}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-home", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    args = parser.parse_args()
    tools = GhidraToolchain(args.ghidra_home.resolve(), args.java_home.resolve())
    config = load_config(ROOT / "configs/default.toml")
    output = ROOT / "workspace/part12-verification"
    output.mkdir(mode=0o700, exist_ok=True)
    store = JobStore(ROOT)
    results = [_approved(store, store.submit(fixture, config), tools) for fixture in FIXTURES]
    control = Path(mkdtemp(prefix="control-", dir=output))
    manifest = _build_control(control, config, control / "control-build.json")
    other = JobStore(control)
    results.append(_approved(other, other.submit("call-graph-elf-control", config), tools))
    short = config | {"limits": config["limits"] | {"job_seconds": 1}}
    timeout = _failure(store, store.submit("score-elf-o0", short), tools, "TIMEOUT", Code.JOB_TIMEOUT,
                       Code.RESULT_TIMEOUT)
    with patch.object(evidence_io, "rename_new", side_effect=OSError("simulated rename failure")):
        publication = _failure(store, store.submit("score-elf-o0", config), tools, "FAILED",
                               Code.PUBLICATION_FAILED, Code.RESULT_FAILED)
    recovery = store.reconcile()
    repeated = _approved(store, store.submit("score-elf-o0", config, retry_of=results[0]["run_id"]), tools)
    if repeated["run_id"] == results[0]["run_id"] or repeated["payload_sha256"] != results[0]["payload_sha256"]:
        raise RuntimeError("retry identity or payload mismatch")
    print(json.dumps({"jobs": results, "timeout": timeout, "publication_failure": publication,
                      "reconciliation": recovery, "retry": repeated, "control_manifest": manifest}, indent=2))


if __name__ == "__main__":
    main()
