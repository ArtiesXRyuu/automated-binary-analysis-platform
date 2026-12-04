"""Check installed license metadata and scan only reviewed source paths for secrets."""

import json
import re
import subprocess
import sys
import tomllib
from importlib import metadata
from pathlib import Path

from detect_secrets.core.scan import scan_file, scan_line
from detect_secrets.settings import default_settings

ROOT = Path(__file__).resolve().parents[1]
_PUBLIC_CHECKSUMS = ("scripts/fixture.py", "scripts/verify_call_graph.py", "tools.lock.json")
_QUALITY_WHEELS = {"setuptools", "coverage", "pip-audit", "detect-secrets"}
_BASELINE = "207129355310b3def136c608b180f68fb37760b9"
_ALLOWED = {"Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "MIT", "MPL-2.0", "PSF-2.0"}
_LEGACY = {
    "Apache Software License": "Apache-2.0", "Apache License 2.0": "Apache-2.0",
    "Apache License": "Apache-2.0", "Apache 2.0": "Apache-2.0", "MIT License": "MIT",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0", "PSFL": "PSF-2.0",
}
_REVIEWED = {("capstone", "5.0.9"): "BSD-3-Clause", ("jinja2", "3.1.6"): "BSD-3-Clause"}


def licenses():
    records = []
    for package in sorted(metadata.distributions(), key=lambda p: p.name.lower()):
        if package.name.lower() == "binarylab":
            continue
        license_ = package.metadata.get("License-Expression") or package.metadata.get("License", "").strip()
        if not license_ or license_ == "UNKNOWN" or "\n" in license_:
            classifiers = [c.rsplit(" :: ", 1)[-1] for c in package.metadata.get_all("Classifier", [])
                           if c.startswith("License ::")]
            license_ = classifiers[0] if len(classifiers) == 1 else ""
        license_ = _REVIEWED.get((package.name.lower(), package.version), _LEGACY.get(license_, license_))
        identities = set(re.split(r"\s+(?:OR|AND)\s+", license_))
        records.append({"name": package.name, "version": package.version, "license": license_,
                        "pass": bool(identities) and identities <= _ALLOWED})
    return records


def _verified_wheel_digests():
    catalog = json.loads((ROOT / "tools.lock.json").read_bytes())["tools"]
    locked = tomllib.loads((ROOT / "uv.lock").read_text())["package"]
    wheels = {row["name"]: {(w["url"], w["hash"]) for w in row.get("wheels", [])} for row in locked}
    declared = {tool["publisher_sha256"] for tool in catalog if tool["name"].lower() in _QUALITY_WHEELS
                and tool["publisher_sha256"] == tool["local_sha256"]
                and tool["artifact_url"].startswith("https://files.pythonhosted.org/")
                and (tool["artifact_url"], "sha256:" + tool["publisher_sha256"]) in wheels[tool["name"].lower()]}
    return {finding.secret_hash for digest in declared for finding in scan_line(json.dumps(digest))
            if finding.type == "Hex High Entropy String"}


def secrets():
    files = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                                    cwd=ROOT).decode().strip("\0").split("\0")
    findings = []
    reviewed = 0
    with default_settings():
        baselines = {}
        for path in _PUBLIC_CHECKSUMS:
            original = subprocess.check_output(["git", "show", f"{_BASELINE}:{path}"], cwd=ROOT, text=True)
            baselines[path] = {item.secret_hash for line in original.splitlines() for item in scan_line(line)
                               if item.type == "Hex High Entropy String"}
        baselines["tools.lock.json"].update(_verified_wheel_digests())
        baselines["scripts/quality_security.py"] = {
            item.secret_hash for item in scan_line(json.dumps(_BASELINE)) if item.type == "Hex High Entropy String"
        }
        for path in sorted(set(files)):
            candidate = ROOT / path
            if not candidate.is_file() or candidate.is_symlink():
                continue
            for item in scan_file(str(candidate)):
                if item.type == "Hex High Entropy String" and item.secret_hash in baselines.get(path, ()):
                    reviewed += 1
                else:
                    findings.append({"path": path, "line": item.line_number, "type": item.type})
    return {"findings": findings, "reviewed_public_digest_detections": reviewed}


def main():
    result = {"schema_version": "1.0.0", "licenses": licenses(), "secrets": secrets()}
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(bool(result["secrets"]["findings"]) or not all(p["pass"] for p in result["licenses"]))


if __name__ == "__main__":
    sys.exit(main())
