"""Read the tracked source inventory and describe locked components."""

import hashlib
import json
import re
import subprocess
import tomllib
from importlib.metadata import version
from pathlib import PurePosixPath

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonValidator

from scripts.quality_security import ROOT, licenses

_RC = "1.0.0rc1"
_ROOT_FILES = {".gitattributes", ".gitignore", "AGENTS.md", "CHANGELOG.md", "CMakeLists.txt", "LICENSE",
               "README.md", "ROADMAP.md", "THIRD_PARTY_NOTICES.md", "known-limitations.md",
               "pyproject.toml", "tools.lock.json", "uv.lock"}
_SOURCE_DIRS = {".github": {".yml"}, "configs": {".toml"}, "docs": {".md"},
                "fixtures": {".c", ".md", ".json"}, "ghidra_scripts": {".java"},
                "native": {".cpp", ".hpp"}, "schemas": {".json"}, "scripts": {".py", ".ps1"},
                "src": {".py", ".html"}, "tests": {".py"}}
_UNSAFE_TEXT = re.compile(rb"/(?:home|Users)/[A-Za-z0-9._-]+/|/(?:tmp)/abap-|https?://[^\s:@/]+:[^\s@/]+@"
                          rb"|[-]{5}BEGIN [A-Z ]*PRIVATE KEY[-]{5}")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, timeout=15)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def acceptable(name):
    path = PurePosixPath(name)
    return (path.as_posix() == name and not path.is_absolute() and ".." not in path.parts
            and "\\" not in name and bool(re.fullmatch(r"[A-Za-z0-9._/-]+", name))
            and (name in _ROOT_FILES or (len(path.parts) > 1 and path.suffix in _SOURCE_DIRS.get(path.parts[0], ()))))


def checked_text(raw):
    raw.decode("utf-8")
    if b"\x00" in raw or _UNSAFE_TEXT.search(raw):
        raise ValueError("non-source or private data in inventory")


def inventory(commit):
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("full source SHA required")
    files = {}
    for line in git("ls-tree", "-rz", commit).split(b"\x00"):
        if not line:
            continue
        metadata, filename = line.decode("utf-8").split("\t", 1)
        mode, kind, identifier = metadata.split()
        if not acceptable(filename) or mode not in {"100644", "100755"} or kind != "blob" or filename in files:
            raise ValueError("unsafe or unapproved source path")
        raw = git("cat-file", "blob", identifier)
        checked_text(raw)
        files[filename] = (int(mode, 8) & 0o777, raw)
    return files


def _name(name):
    return re.sub(r"[-_.]+", "-", name.lower())


def _reachable(roots, graph):
    reachable = set()
    pending = list(roots)
    while pending:
        name = pending.pop()
        if name not in reachable:
            reachable.add(name)
            pending.extend(graph[name])
    return reachable


def _licensed(license_id):
    if " OR " in license_id or " AND " in license_id:
        return [{"expression": license_id}]
    return [{"license": {"id": license_id}}]


def _category(groups):
    return [{"name": "binarylab:scope", "value": name} for name in groups]


def project_license(source):
    project = tomllib.loads(source["pyproject.toml"][1].decode("utf-8"))["project"]
    license_id = project.get("license")
    if license_id is not None and (license_id != "MIT" or "LICENSE" not in source):
        raise ValueError("project license and source inventory disagree")
    return license_id


def sbom(source):
    lock = tomllib.loads(source["uv.lock"][1].decode("utf-8"))
    packages = {_name(row["name"]): row for row in lock["package"]}
    lists = packages.pop("binarylab")
    project = tomllib.loads(source["pyproject.toml"][1].decode("utf-8"))["project"]
    if project["version"] != _RC or version("binarylab") != _RC or lists["version"] != _RC:
        raise ValueError("candidate version mismatch")
    installed = {_name(row["name"]): row for row in licenses()}
    if set(installed) != set(packages):
        raise ValueError("installed and locked component lists differ")
    graph = {name: [_name(dep["name"]) for dep in row.get("dependencies", [])]
             for name, row in packages.items()}
    roots = [*lists.get("dependencies", [])]
    for deps in lists.get("optional-dependencies", {}).values():
        roots.extend(deps)
    scopes = {"application": _reachable((_name(r["name"]) for r in roots), graph)}
    for group, deps in lists["dev-dependencies"].items():
        scope = "build" if group == "build" else "development:" + group
        scopes[scope] = _reachable((_name(r["name"]) for r in deps), graph)
    components = []
    for name, row in sorted(packages.items()):
        version_ = row["version"]
        recorded = installed[name]
        if recorded["version"] != version_ or not recorded["pass"]:
            raise ValueError("unverified installed package")
        origin = row["source"]["registry"]
        components.append({"type": "library", "name": name, "version": version_,
                           "bom-ref": f"pypi:{name}:{version_}", "purl": f"pkg:pypi/{name}@{version_}",
                           "licenses": _licensed(recorded["license"]),
                           "externalReferences": [{"type": "distribution", "url": origin}],
                           "properties": _category([k for k, scope in scopes.items() if name in scope])})
    license_id = project_license(source)
    owned_license = {"licenses": _licensed(license_id)} if license_id else {}
    for name in ("checked-reader", "build-contract"):
        components.append({"type": "library", "name": name, "version": _RC,
                           "bom-ref": f"native:{name}", "properties": _category(["native:project-source"]),
                           **owned_license})
    tools = json.loads(source["tools.lock.json"][1])["tools"]
    for tool in tools:
        name = tool["name"]
        if name not in {"Ghidra", "JDK", "GCC / G++", "uv", "Python"}:
            continue
        component = {"type": "application", "name": name, "version": tool["installed_version"],
                     "bom-ref": f"external:{name}", "properties": _category(["externally-provisioned"]),
                     "externalReferences": [{"type": "website", "url": tool["official_url"]}],
                     "licenses": [{"license": {"name": tool["license"]}}]}
        if tool.get("publisher_sha256"):
            component["hashes"] = [{"alg": "SHA-256", "content": tool["publisher_sha256"]}]
        components.append(component)
    result = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components,
              "metadata": {"component": {"type": "application", "name": "binarylab", "version": _RC,
                                         "bom-ref": "binarylab", **owned_license}}}
    check_sbom(json.dumps(result))
    return result


def check_sbom(raw):
    error = JsonValidator(SchemaVersion.V1_6).validate_str(raw)
    if error is not None:
        raise ValueError("CycloneDX validation failed")
