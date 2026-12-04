"""Record a deliberately mismatched educational manifest under an isolated root."""

import argparse
import json
from pathlib import Path
from shutil import copyfile
from tempfile import mkdtemp

from scripts.verify_reporting import ROOT, _run
from src.binarylab.config import load_config
from src.binarylab.errors import ErrorCode, IngestError
from src.binarylab.ingest import ingest_fixture
from src.binarylab.job_store import JobStore


def rejection(cli):
    base = ROOT / "workspace/part15"
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    root = Path(mkdtemp(dir=base, prefix="rejection-"))
    document = json.loads((ROOT / "workspace/fixtures/manifest-part02.json").read_bytes())
    original = next(row for row in document["fixtures"] if row["id"] == "score-elf-o0")
    for name in ("fixtures/manifest.schema.json", original["path"], original["source"]["path"]):
        target = root / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        copyfile(ROOT / name, target)
    mismatch = original | {"expected_sha256": "0" * 64}
    manifest = root / "workspace/fixtures/manifest-part02.json"
    manifest.write_text(json.dumps(document | {"fixtures": [mismatch]}))
    try:
        ingest_fixture(original["id"], repository=root, config=load_config(ROOT / "configs/default.toml"))
    except IngestError as error:
        if error.code != ErrorCode.HASH_MISMATCH:
            raise
    else:
        raise RuntimeError("mismatched manifest was accepted")
    raw, diagnostic = _run([cli, "analyze", "--fixture-id", original["id"], "--profile", "full"], root, 3)
    row = json.loads(raw)
    if row["status"] != "REJECTED" or row["reason_code"] != "INPUT_REJECTED" or b"INPUT_REJECTED" not in diagnostic:
        raise RuntimeError("unexpected rejection outcome")
    store = JobStore(root, read_only=True)
    with store.connection() as conn:
        if conn.execute("SELECT count(*) FROM runs").fetchone()[0]:
            raise RuntimeError("invalid result entered run store")
    if list((store.path / "results").iterdir()):
        raise RuntimeError("unexpected publication")
    return row | {"cli_exit": 3, "ingestion_reason": "HASH_MISMATCH", "published": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(rejection(str(args.cli.resolve())), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
