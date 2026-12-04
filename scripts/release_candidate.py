"""Create and verify the private source release candidate from committed inputs."""

import argparse
import gzip
import hashlib
import io
import json
import re
import tarfile
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from tempfile import mkdtemp

from jsonschema import Draft202012Validator
from referencing import Registry

from scripts.release_inventory import (
    ROOT,
    check_sbom,
    checked_text,
    git,
    inventory,
    project_license,
    sbom,
    sha,
)
from src.binarylab._job_types import canonical_run
from src.binarylab.job_store import JobStore
from src.binarylab.manifest import _unique_keys
from src.binarylab.reporting import (
    _export_validator,
    html_export,
    json_export,
    published,
)

_PREFIX = "binarylab-1.0.0rc1"
_ALLOWED_FIXTURES = ("score-elf-o0", "score-elf-o2")
_MANIFEST = "release-manifest.json"
_SUMS = "SHA256SUMS"
_ARCHIVE = "source.tar.gz"
_REPORTS = tuple(f"{fixture}.{kind}" for fixture in _ALLOWED_FIXTURES for kind in ("json", "html"))
_PAYLOAD = {_ARCHIVE, "sbom.cdx.json", "verification.json", *_REPORTS}
_MAX = 32 * 1024 * 1024
_INVENTORY = {_MANIFEST, _SUMS, *_PAYLOAD}


def dumps(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()


def loads(value):
    return json.loads(value, object_pairs_hook=_unique_keys)


class OfflinePage(HTMLParser):
    def handle_starttag(self, tag, attributes):
        if tag in {"script", "iframe", "object", "embed", "base", "link"}:
            raise ValueError("active HTML content in sample")
        if any(key.startswith("on") or key in {"src", "href", "action", "srcdoc"} for key, _ in attributes):
            raise ValueError("external or executable HTML attribute")


def source_archive(source):
    stream = io.BytesIO()
    with (gzip.GzipFile(fileobj=stream, mode="wb", filename="", mtime=0) as compressed,
          tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive):
        for filename, (mode, raw) in sorted(source.items()):
            entry = tarfile.TarInfo(f"{_PREFIX}/{filename}")
            entry.mode = mode
            entry.size = len(raw)
            archive.addfile(entry, io.BytesIO(raw))
    return stream.getvalue()


def verify_archive(archive_path, source):
    seen = set()
    with tarfile.open(archive_path, mode="r|gz") as archive:
        for entry in archive:
            name = entry.name.removeprefix(_PREFIX + "/")
            if (not entry.name.startswith(_PREFIX + "/") or entry.type != tarfile.REGTYPE or entry.pax_headers
                    or name not in source or name in seen):
                raise ValueError("archive member outside tracked source inventory")
            mode, raw = source[name]
            stream = archive.extractfile(entry)
            if stream is None or entry.mode != mode or entry.size != len(raw) or stream.read() != raw:
                raise ValueError("archive member differs from committed source")
            seen.add(name)
    if seen != source.keys():
        raise ValueError("archive is missing tracked source")


def _acceptance(source):
    matches = re.findall(rb"^\| (A\d{2}) \| [^\n]* \| (PASS|FAIL|BLOCKED|NOT RUN) \|$",
                         source["docs/acceptance.md"][1], re.MULTILINE)
    if [name.decode() for name, _ in matches] != [f"A{n:02}" for n in range(1, 76)]:
        raise ValueError("incomplete acceptance matrix")
    counts = Counter(status.decode() for _, status in matches)
    approval = ("Separate stable-release approval" if project_license(source)
                else "Project license decision and separate release approval")
    return ({s: counts[s] for s in ("PASS", "FAIL", "BLOCKED", "NOT RUN")},
            [f"{name.decode()}: {status.decode()}" for name, status in matches if status != b"PASS"]
            + [approval])


def _check_manifest(value, source):
    schema = loads(source["schemas/release-manifest-v1.json"][1])
    Draft202012Validator(schema, registry=Registry()).validate(value)


def _sha_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _verify_folder(folder):
    if folder.is_symlink() or {p.name for p in folder.iterdir()} != _INVENTORY:
        raise ValueError("unexpected release inventory")
    if any(p.is_symlink() or not p.is_file() or not 0 < p.stat().st_size <= _MAX for p in folder.iterdir()):
        raise ValueError("unsafe release artifact type or size")
    manifest = loads((folder / _MANIFEST).read_bytes())
    source = inventory(manifest["source_commit"])
    _check_manifest(manifest, source)
    if (manifest["acceptance"], manifest["blockers"]) != _acceptance(source):
        raise ValueError("acceptance manifest differs from committed source")
    if manifest["schemas"] != _schema_digests(source):
        raise ValueError("schema manifest differs from committed source")
    if [row["name"] for row in manifest["artifacts"]] != sorted(_PAYLOAD):
        raise ValueError("invalid manifest artifact list")
    for row in manifest["artifacts"]:
        path = folder / row["name"]
        if row["size_bytes"] != path.stat().st_size or row["sha256"] != _sha_file(path):
            raise ValueError("manifest size or digest mismatch")
    actual_sums = (folder / _SUMS).read_text(encoding="ascii")
    computed = "".join(f"{_sha_file(folder / name)}  {name}\n" for name in sorted(_INVENTORY - {_SUMS}))
    if computed != actual_sums:
        raise ValueError("checksum inventory mismatch")
    verify_archive(folder / _ARCHIVE, source)
    raw_bom = (folder / "sbom.cdx.json").read_text()
    check_sbom(raw_bom)
    if loads(raw_bom) != sbom(source):
        raise ValueError("SBOM differs from installed and locked component inventory")
    for fixture in _ALLOWED_FIXTURES:
        raw = (folder / f"{fixture}.json").read_bytes()
        checked_text(raw)
        data = loads(raw)
        _export_validator().validate(data)
        if data["run"]["fixture_id"] != fixture:
            raise ValueError("fixture mismatch in sanitized report")
        raw = (folder / f"{fixture}.html").read_bytes()
        checked_text(raw)
        OfflinePage().feed(raw.decode("utf-8"))
    checked_text((folder / "verification.json").read_bytes())
    return manifest


def _schema_digests(source):
    return {name: sha(raw) for name, (_, raw) in source.items() if name.startswith("schemas/")}


def package(commit, campaign, quality, rejection):
    if git("rev-parse", "HEAD").decode().strip() != commit or git("status", "--porcelain"):
        raise ValueError("package requires clean candidate checkout")
    source = inventory(commit)
    acceptance, blockers = _acceptance(source)
    coverage = quality["coverage"]
    tests = quality["tests"]
    if not coverage["target_met"] or tests["run"] < 303 or tests["failed"] or tests["errors"] or tests["skipped"]:
        raise ValueError("campaign did not pass supported Python gates")
    if len(campaign["jobs"]) != 4 or not all(job["status"] == "PARTIAL" and job["api_status"] == 200
                                           for job in campaign["jobs"]):
        raise ValueError("incomplete final ELF evidence")
    if rejection["status"] != "REJECTED" or rejection["cli_exit"] != 3 or rejection["published"] is not False:
        raise ValueError("rejection evidence unavailable")
    toolchain = quality["environment"] | {"ghidra": "12.2", "jdk": "25.0.5.1+2", "setuptools": "84.1.0"}
    payload = {
        _ARCHIVE: source_archive(source),
        "sbom.cdx.json": dumps(sbom(source)),
        "verification.json": dumps({"schema_version": "1.0.0", "source_commit": commit, "tests": tests,
                                     "python_coverage": coverage["totals"], "elf_results": campaign["jobs"],
                                     "rejection": rejection, "benchmark": {
                                         "origin": "Part 14 historical evidence",
                                         "record": "docs/development/part-14.md",
                                         "record_sha256": sha(source["docs/development/part-14.md"][1]),
                                         "verified_elf_builds": 15, "blocked_pe_builds": 10,
                                         "runs": 60, "timeouts": 0, "failures": 0,
                                     }}),
    }
    store = JobStore(ROOT, read_only=True)
    for fixture in _ALLOWED_FIXTURES:
        row, = [job for job in campaign["jobs"] if job["fixture"] == fixture]
        result = published(store, canonical_run(row["run_id"]))
        if result.run["fixture_id"] != fixture or result.features["payload_sha256"] != row["payload_sha256"]:
            raise ValueError("demo result does not match campaign")
        for kind, exporter in (("json", json_export), ("html", html_export)):
            raw = exporter(result)
            checked_text(raw)
            if sha(raw) != row["exports"][kind]["sha256"]:
                raise ValueError("demo export does not match campaign")
            payload[f"{fixture}.{kind}"] = raw
    manifest = {"schema_version": "1.0.0", "candidate_version": "v1.0.0-rc.1", "python_package_version": "1.0.0rc1",
                "source_commit": commit, "toolchain": toolchain, "schemas": _schema_digests(source),
                "acceptance": acceptance, "blockers": blockers,
                "artifacts": [{"name": name, "size_bytes": len(raw), "sha256": sha(raw)}
                              for name, raw in sorted(payload.items())]}
    _check_manifest(manifest, source)
    payload[_MANIFEST] = dumps(manifest)
    payload[_SUMS] = "".join(f"{sha(raw)}  {name}\n" for name, raw in sorted(payload.items())).encode("ascii")
    base = ROOT / "workspace/part15"
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = Path(mkdtemp(dir=base, prefix="candidate-"))
    for name, raw in payload.items():
        with (folder / name).open("xb") as stream:
            stream.write(raw)
    if _verify_folder(folder) != manifest:
        raise ValueError("independent verification rejected candidate")
    return folder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="operation", required=True)
    build = modes.add_parser("build")
    for name in ("campaign", "quality", "rejection"):
        build.add_argument(f"--{name}", type=Path, required=True)
    build.add_argument("--source-commit", required=True)
    verify = modes.add_parser("verify")
    verify.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.operation == "build":
        print(package(args.source_commit, *(loads(path.read_bytes()) for path in
                                            (args.campaign, args.quality, args.rejection))))
    else:
        print(dumps(_verify_folder(args.directory)).decode().rstrip())


if __name__ == "__main__":
    main()
