"""BinaryLab's operator CLI for approved fixtures and verified results."""

import argparse
import ctypes
import os
import shutil
import signal
import sqlite3
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from jinja2 import TemplateError

from . import _posix
from ._job_evidence import digest, json_bytes
from ._job_types import Code, JobError, canonical_run
from ._resources import data_file
from .adapters.ghidra_process import GhidraError, GhidraToolchain
from .config import ConfigError, load_config
from .errors import IngestError
from .job_store import JobStore
from .job_worker import run_next
from .manifest import approved_fixtures
from .reporting import (
    ReportError,
    html_export,
    json_export,
    list_runs,
    lookup,
    public_run,
    published,
)

_VERSIONS = {"fastapi": "0.165.0", "jinja2": "3.1.6", "uvicorn": "0.55.0", "lief": "0.17.6",
             "capstone": "5.0.9", "networkx": "3.7"}
_EXIT = {Code.INVALID_RUN_ID: 2, Code.RESULT_REJECTED: 3, Code.INCOMPATIBLE_DATABASE: 4,
         Code.UNSAFE_STORE: 4}
_REPORT_ERRORS = {"INVALID_PAGE", "INVALID_BIND", "RUN_NOT_FOUND"}
_TOOL_VARS = ("BINARYLAB_GHIDRA_HOME", "BINARYLAB_JAVA_HOME")


class RequirementError(ValueError):
    """A missing or incompatible operator prerequisite."""


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "binarylab: INVALID_COMMAND\n")


def _parser():
    parser = Parser(prog="binarylab", description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("doctor")
    for noun in ("fixtures", "runs"):
        group = commands.add_parser(noun)
        listing = group.add_subparsers(required=True).add_parser("list")
        if noun == "runs":
            listing.add_argument("--limit", type=int, default=25)
            listing.add_argument("--offset", type=int, default=0)
    analyze = commands.add_parser("analyze", allow_abbrev=False)
    analyze.add_argument("--fixture-id", required=True)
    analyze.add_argument("--profile", choices=("full", "quick"), default="full")
    for name, format_ in (("show", None), ("export", "json"), ("report", "html")):
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument("--run-id", required=True)
        if format_:
            command.add_argument("--format", choices=(format_,), required=True)
    server = commands.add_parser("serve", allow_abbrev=False)
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", type=int, default=8765)
    return parser


def _toolchain():
    homes = [os.environ.get(name, "") for name in _TOOL_VARS]
    if any(not Path(home).is_absolute() for home in homes):
        raise RequirementError("TOOLCHAIN_UNAVAILABLE")
    tools = GhidraToolchain(*map(Path, homes))
    tools.validate()
    return tools


def _profile(name):
    config = load_config(data_file("configs", "default.toml"))
    if name == "quick":
        stricter = {"functions": 128, "instructions": 4096, "blocks": 1024, "edges": 2048, "job_seconds": 90}
        for key, maximum in stricter.items():
            config["limits"][key] = min(config["limits"][key], maximum)
    return config


def doctor(repository: Path) -> dict:
    _posix.require_secure_io()
    if sys.version_info[:2] != (3, 12) or sqlite3.sqlite_version_info < (3, 37):
        raise RequirementError("RUNTIME_INCOMPATIBLE")
    if (not hasattr(signal, "pidfd_send_signal") or not hasattr(os, "memfd_create")
            or not hasattr(os, "pidfd_open") or not Path("/proc/self/stat").is_file()):
        raise RequirementError("SUPERVISION_UNAVAILABLE")
    if not hasattr(ctypes.CDLL(None), "renameat2") or not hasattr(ctypes.CDLL(None), "prctl"):
        raise RequirementError("SUPERVISION_UNAVAILABLE")
    os.close(os.pidfd_open(os.getpid()))
    os.close(os.memfd_create("binarylab-doctor", os.MFD_CLOEXEC))
    for name in ("readelf", "objdump", "nm"):
        if shutil.which(name, path=os.defpath) is None:
            raise RequirementError("REFERENCE_TOOL_UNAVAILABLE")
    versions = {name: version(name) for name in _VERSIONS}
    if versions != _VERSIONS:
        raise RequirementError("LOCKED_VERSION_MISMATCH")
    _toolchain()
    _profile("full")
    with _posix.repository(repository) as root, _posix.directory(root, ("workspace",)) as workspace:
        if os.fstat(workspace).st_uid != os.geteuid() or not os.access("workspace", os.W_OK | os.X_OK, dir_fd=root):
            raise RequirementError("WORKSPACE_UNAVAILABLE")
        count = len(approved_fixtures(root))
    if (repository / "workspace/job-store").exists():
        JobStore(repository, read_only=True)
    return {"status": "ok", "python": ".".join(map(str, sys.version_info[:3])), "sqlite": sqlite3.sqlite_version,
            "packages": versions, "ghidra": "12.2", "jdk": "25.0.5.1+2", "approved_fixtures": count}


def _diagnostic(code):
    print(f"binarylab: {code}", file=sys.stderr)


def _emit(raw, *, checksum=False):
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()
    if checksum:
        _diagnostic("SHA256=" + digest(raw))


def _json(document):
    _emit(json_bytes(document) + b"\n")


def _analyze(repository, args):
    tools = _toolchain()
    store = JobStore(repository)
    run_id = store.submit(args.fixture_id, _profile(args.profile))
    row = lookup(store, run_id)
    if row["status"] != "REJECTED":
        terminal = run_next(store, toolchain=tools, run_id=run_id)
        row = lookup(store, run_id) if terminal is None else terminal
        if row.get("run_id") != run_id:
            raise JobError(Code.STALE_CLAIM)
    state = row["status"]
    if state in {"PARTIAL", "SUCCESS"}:
        verified = published(store, run_id)
        _json(verified.run)
        return 5 if state == "PARTIAL" else 0
    _json(public_run(row))
    _diagnostic(row["reason_code"] or "STORE_BUSY")
    return 3 if state == "REJECTED" else 6


def _dispatch(repository, args):
    if args.command == "doctor":
        _json(doctor(repository))
    elif args.command == "fixtures":
        with _posix.repository(repository) as root:
            fixtures = approved_fixtures(root)
        _json({"fixtures": [{"fixture_id": f.fixture_id, "size_bytes": f.size_bytes, "sha256": f.sha256,
                             "format": f.format, "architecture": f.architecture}
                            for _, f in sorted(fixtures.items())]})
    elif args.command == "analyze":
        return _analyze(repository, args)
    elif args.command == "serve":
        from .local_api import serve

        try:
            serve(repository, args.host, args.port)
        except SystemExit as error:
            if error.code:
                raise RequirementError("SERVER_UNAVAILABLE") from None
    else:
        if args.command == "runs" and (not 1 <= args.limit <= 100 or not 0 <= args.offset <= 10_000):
            raise ReportError("INVALID_PAGE")
        if hasattr(args, "run_id"):
            canonical_run(args.run_id)
        store = JobStore(repository, read_only=True)
        if args.command == "runs":
            _json(list_runs(store, args.limit, args.offset))
        else:
            result = published(store, args.run_id)
            if args.command == "show":
                _json({"run": result.run, "manifest": result.manifest,
                       "feature_payload_sha256": result.features["payload_sha256"]})
            elif args.command == "export":
                _emit(json_export(result), checksum=True)
            else:
                _emit(html_export(result), checksum=True)
    return 0


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        return _dispatch(Path.cwd(), args)
    except JobError as error:
        _diagnostic(error.code)
        return _EXIT.get(error.code, 6)
    except ReportError as error:
        code = str(error)
        _diagnostic(code if code in _REPORT_ERRORS else "REPORT_FAILED")
        return 2 if code in {"INVALID_PAGE", "INVALID_BIND"} else 6
    except ConfigError:
        _diagnostic("INVALID_CONFIGURATION")
        return 2
    except (RequirementError, GhidraError, PackageNotFoundError, ImportError, IngestError):
        _diagnostic("ENVIRONMENT_UNAVAILABLE")
        return 4
    except sqlite3.Error:
        _diagnostic("STORE_UNAVAILABLE")
        return 6
    except OSError:
        _diagnostic("IO_UNAVAILABLE")
        return 4 if args.command in {"doctor", "serve"} else 6
    except (TemplateError, KeyError, TypeError, ValueError):
        _diagnostic("OPERATION_FAILED")
        return 6


if __name__ == "__main__":
    sys.exit(main())
