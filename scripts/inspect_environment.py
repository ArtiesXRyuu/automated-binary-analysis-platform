#!/usr/bin/env python3
"""Report the current development environment without changing its configuration."""

import importlib.metadata
import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

TOOLS = {
    "cc": ("--version",), "c++": ("--version",), "gcc": ("--version",),
    "clang": ("--version",), "cmake": ("--version",), "ctest": ("--version",),
    "ninja": ("--version",), "git": ("--version",), "ld": ("--version",),
    "readelf": ("--version",), "nm": ("--version",), "strip": ("--version",),
    "file": ("--version",), "java": ("-version",), "javac": ("-version",),
    "uv": ("--version",), "x86_64-w64-mingw32-gcc": ("--version",),
}
PACKAGES = (
    "lief", "capstone", "networkx", "pydantic", "fastapi", "jinja2", "uvicorn",
    "pytest", "ruff", "mypy", "jsonschema", "setuptools", "pip",
)


def read_text(path):
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def tool_version(name, args):
    path = shutil.which(name)
    if path is None:
        return None
    try:
        result = subprocess.run([path, *args], capture_output=True, text=True, errors="replace",
                                timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"error": type(error).__name__}
    lines = (result.stdout or result.stderr).strip().splitlines()
    return {"exit_status": result.returncode, "version": lines[0] if lines else None}


def installed_versions():
    versions = {}
    for package in PACKAGES:
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = None
    return versions


def inventory():
    os_release = platform.freedesktop_os_release() if sys.platform.startswith("linux") else {}
    disk = shutil.disk_usage(Path(__file__).resolve().parents[1])
    memory = read_text(Path("/proc/meminfo")) or ""
    ghidra_home = os.environ.get("GHIDRA_HOME")
    ghidra_properties = (
        read_text(Path(ghidra_home) / "Ghidra/application.properties") if ghidra_home else None
    )
    return {
        "platform": {
            "system": platform.system(), "release": platform.release(),
            "distribution": os_release.get("PRETTY_NAME"), "architecture": platform.machine(),
        },
        "resources": {
            "visible_cpus": len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity")
            else os.cpu_count(),
            "cpu_quota": read_text(Path("/sys/fs/cgroup/cpu.max")),
            "memory_limit_bytes": read_text(Path("/sys/fs/cgroup/memory.max")),
            "memory_visible": [line for line in memory.splitlines()
                               if line.startswith(("MemTotal:", "MemAvailable:"))],
            "disk_total_bytes": disk.total, "disk_free_bytes": disk.free,
        },
        "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
        "tools": {name: tool_version(name, args) for name, args in TOOLS.items()},
        "optional_tools": {
            "msvc_on_path": shutil.which("cl") is not None,
            "ghidra_headless_on_path": shutil.which("analyzeHeadless") is not None,
            "ghidra_properties": [line for line in (ghidra_properties or "").splitlines()
                                  if line.startswith(("application.version=",
                                                      "application.java.min="))],
        },
        "python_packages": installed_versions(),
    }


if __name__ == "__main__":
    print(json.dumps(inventory(), indent=2))
