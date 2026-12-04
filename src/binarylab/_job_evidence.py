"""Descriptor-relative validation and publication of fixed result bundles."""

import ctypes
import hashlib
import json
import os
import stat
from uuid import uuid4

from . import _posix, function_features
from ._job_types import MAX_RESULTS, Code, JobError, canonical_run
from .errors import IngestError
from .manifest import _invalid_constant, _unique_keys

ANALYSIS = "analysis.json"
FEATURES = "function-features.json"
MANIFEST = "manifest.json"
FILES = (ANALYSIS, FEATURES)
MANIFEST_LIMIT = 16384


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def json_bytes(data) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def validate_pair(analysis: bytes, features: bytes, run, budget: int) -> str:
    if type(analysis) is not bytes or type(features) is not bytes:
        raise JobError(Code.INVALID_EVIDENCE)
    if len(analysis) + len(features) > budget:
        raise JobError(Code.EXPORT_LIMIT)
    try:
        report = function_features._read(analysis, budget, "analysis-v1.json")
        feature = function_features.read_features(features, max_bytes=budget)
        payload = feature["payload"]
        binary = payload["binary"]
        original = {f["id"]: (f["entry"], f["name"]) for f in (report.get("functions") or [])}
        projected = {f["core_id"]: (f["entry"], f["name"]) for f in payload["functions"]}
        if not (
            report["run_id"] == feature["run"]["id"] == run["run_id"]
            and report["binary_id"] == binary["id"] == run["binary_id"]
            and report["config_sha256"] == payload["analysis"]["configuration_sha256"] == run["config_hash"]
            and report["input"] == {"fixture_id": run["fixture_id"], "size_bytes": run["size_bytes"]}
            and binary["size_bytes"] == run["size_bytes"]
            and report["format"] == binary["format"] == run["format"]
            and report["architecture"] == binary["architecture"] == "x86_64"
            and report["status"] == payload["analysis"]["status"] in {"PARTIAL", "SUCCESS"}
            and sorted(report["engines"], key=lambda engine: engine["name"]) == payload["analysis"]["engines"]
            and len(original) == len(report.get("functions") or []) and original == projected
        ):
            raise ValueError
        return report["status"]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise JobError(Code.INVALID_EVIDENCE) from None


def rename_new(parent: int, old: str, destination: int, new: str) -> None:
    """Atomically rename on Linux with RENAME_NOREPLACE."""
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        renameat2 = libc.renameat2
    except AttributeError:
        raise JobError(Code.UNSAFE_STORE) from None
    if renameat2(parent, os.fsencode(old), destination, os.fsencode(new), 1) != 0:
        raise OSError(ctypes.get_errno(), "no-replace rename failed")


def write_new(parent: int, name: str, content: bytes) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_EXCL | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fchmod(stream.fileno(), 0o400)
        os.fsync(stream.fileno())


def read_fixed(parent: int, name: str, maximum: int) -> bytes:
    with _posix.regular_file(parent, (name,)) as (fd, before):
        if (not 0 <= before.st_size <= maximum or before.st_nlink != 1 or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o400):
            raise JobError(Code.RESULT_CORRUPT)
        output = bytearray()
        while chunk := _posix.read_chunk(fd, min(65536, maximum - len(output) + 1)):
            output.extend(chunk)
            if len(output) > maximum:
                raise JobError(Code.RESULT_CORRUPT)
        if not _posix.unchanged(fd, before, len(output)):
            raise JobError(Code.RESULT_CORRUPT)
        return bytes(output)


def result_budget(run) -> int:
    return min(MAX_RESULTS, json.loads(run["config_json"])["limits"]["report_bytes"])


def publish_bundle(root: int, run, analysis: bytes, features: bytes, elapsed_ms: int) -> str:
    records = {ANALYSIS: analysis, FEATURES: features}
    budget = result_budget(run)
    manifest = json_bytes({
        "version": "1.0.0", "run_id": run["run_id"], "binary_id": run["binary_id"],
        "config_sha256": run["config_hash"], "elapsed_ms": elapsed_ms,
        "artifacts": [{"name": name, "size_bytes": len(records[name]), "sha256": digest(records[name])} for name in FILES],
    })
    if sum(map(len, records.values())) + len(manifest) > budget:
        raise JobError(Code.EXPORT_LIMIT)
    name = "bundle-" + run["run_id"] + "-" + uuid4().hex
    with _posix.directory(root, ("staging",)) as staging, _posix.directory(root, ("results",)) as results:
        os.mkdir(name, 0o700, dir_fd=staging)
        os.fsync(staging)
        with _posix.directory(staging, (name,)) as bundle:
            for filename, content in records.items():
                write_new(bundle, filename, content)
            write_new(bundle, MANIFEST, manifest)
            os.fsync(bundle)
        rename_new(staging, name, results, run["run_id"])
        with _posix.directory(results, (run["run_id"],)) as bundle:
            os.fchmod(bundle, 0o500)
            os.fsync(bundle)
        os.fsync(results)
        os.fsync(staging)
    return digest(manifest)


def quarantine_entry(parent: int, name: str, destination: int, category: str) -> None:
    target = category + "-" + uuid4().hex
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & stat.S_IWUSR:
        # Moving a directory across parents requires permission to update its parent link.
        with _posix.directory(parent, (name,), trusted=False) as pinned:
            os.fchmod(pinned, stat.S_IMODE(info.st_mode) | stat.S_IWUSR)
            try:
                rename_new(parent, name, destination, target)
            finally:
                os.fchmod(pinned, stat.S_IMODE(info.st_mode))
                os.fsync(pinned)
    else:
        rename_new(parent, name, destination, target)


def read_bundle(root: int, run) -> dict[str, bytes]:
    budget = result_budget(run)
    run_id = canonical_run(run["run_id"])
    try:
        with _posix.directory(root, ("results", run_id)) as bundle:
            info = os.fstat(bundle)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o500:
                raise JobError(Code.RESULT_CORRUPT)
            expected = {*FILES, MANIFEST}
            with os.scandir(bundle) as entries:
                for entry in entries:
                    if entry.name not in expected:
                        raise JobError(Code.RESULT_CORRUPT)
                    expected.remove(entry.name)
            if expected:
                raise JobError(Code.RESULT_CORRUPT)
            raw = read_fixed(bundle, MANIFEST, min(MANIFEST_LIMIT, budget))
            if digest(raw) != run["result_hash"]:
                raise JobError(Code.RESULT_CORRUPT)
            manifest = json.loads(raw, object_pairs_hook=_unique_keys, parse_constant=_invalid_constant)
            if (set(manifest) != {"version", "run_id", "binary_id", "config_sha256", "elapsed_ms", "artifacts"}
                    or manifest["version"] != "1.0.0" or manifest["run_id"] != run_id
                    or manifest["binary_id"] != run["binary_id"] or manifest["config_sha256"] != run["config_hash"]
                    or type(manifest["elapsed_ms"]) is not int
                    or not 0 <= manifest["elapsed_ms"] <= json.loads(run["config_json"])["limits"]["job_seconds"] * 1000
                    or not isinstance(manifest["artifacts"], list) or len(manifest["artifacts"]) != len(FILES)):
                raise JobError(Code.RESULT_CORRUPT)
            used = len(raw)
            result = {}
            for name, entry in zip(FILES, manifest["artifacts"], strict=True):
                if (set(entry) != {"name", "size_bytes", "sha256"} or entry["name"] != name
                        or type(entry["size_bytes"]) is not int or not 0 < entry["size_bytes"] <= budget - used):
                    raise JobError(Code.RESULT_CORRUPT)
                content = read_fixed(bundle, name, entry["size_bytes"])
                if len(content) != entry["size_bytes"] or digest(content) != entry["sha256"]:
                    raise JobError(Code.RESULT_CORRUPT)
                result[name] = content
                used += len(content)
            if validate_pair(result[ANALYSIS], result[FEATURES], run, budget) != run["status"]:
                raise JobError(Code.RESULT_CORRUPT)
            return result | {MANIFEST: raw}
    except (OSError, IngestError, ValueError, TypeError, KeyError, RecursionError):
        raise JobError(Code.RESULT_CORRUPT) from None
