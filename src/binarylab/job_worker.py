"""Keep job ownership in the controller while a fixed subprocess analyzes evidence."""

import os
import shutil
import subprocess
from contextlib import nullcontext, suppress
from tempfile import TemporaryFile
from time import monotonic

from . import _job_evidence as evidence_io
from . import _posix
from ._job_guardian import EXIT_CODES, guardian_command
from ._job_types import Code, JobError
from .adapters.ghidra_process import GhidraToolchain
from .errors import IngestError
from .job_store import JobStore, _cleanup_pending, verified_input

_REQUEST_KEYS = ("run_id", "fixture_id", "binary_id", "config_hash", "size_bytes", "format",
                 "snapshot_dev", "snapshot_ino", "config_json")


def run_next(store: JobStore, *, toolchain: GhidraToolchain, run_id: str | None = None,
             observations: dict | None = None) -> dict | None:
    """Run one claimed job and return its independently committed index record."""
    # Toolchain locations are trusted operator configuration, separate from submitted fixture IDs.
    toolchain.validate()
    if observations is not None:
        observations["peak_rss_bytes"] = None
    with (TemporaryFile() if observations is not None else nullcontext(None)) as metrics, store.worker_lease() as lease:
        claim = store.claim(lease, run_id=run_id)
        if claim is None:
            return None
        record = store._descriptor(lease, claim)
        name = "work-" + claim.run_id
        work = store.path / "staging" / name
        created = False
        guardian_reaped = True
        try:
            with verified_input(store.repository, record):
                pass
            with store._roots() as root, _posix.directory(root, ("staging",)) as staging:
                os.mkdir(name, 0o700, dir_fd=staging)
                created = True
                with _posix.directory(staging, (name,)) as directory:
                    os.mkdir("scratch", 0o700, dir_fd=directory)
                    evidence_io.write_new(directory, "request.json", evidence_io.json_bytes({
                        "repository": str(store.repository),
                        "record": {key: record[key] for key in _REQUEST_KEYS},
                        "ghidra": str(toolchain.ghidra_home.absolute()), "java": str(toolchain.java_home.absolute()),
                    }))
                    os.fsync(directory)
                os.fsync(staging)
                store._deadline(claim)
                descriptor = metrics.fileno() if metrics is not None else None
                command = guardian_command(work, claim.deadline, os.getpid(), descriptor)
                inherited = (lease.fd,) if descriptor is None else (lease.fd, descriptor)
                guardian = subprocess.Popen(command,
                                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL, close_fds=True, pass_fds=inherited,
                                            cwd=work, env={"PATH": os.defpath, "LC_ALL": "C"})
                guardian_reaped = False
                try:
                    code = guardian.wait(timeout=max(0, claim.deadline - monotonic()) + 7)
                    guardian_reaped = True
                    if metrics is not None:
                        with suppress(OSError):
                            raw = os.pread(descriptor, 8, 0)
                            if len(raw) == 8:
                                observations["peak_rss_bytes"] = int.from_bytes(raw, "little")
                except subprocess.TimeoutExpired:
                    # A stuck guardian retains its lease. Recovery requires proven cleanup.
                    raise JobError(Code.SUPERVISION_FAILED) from None
                if _cleanup_pending(staging, claim.run_id):
                    raise JobError(Code.SUPERVISION_FAILED)
                if code:
                    raise JobError(EXIT_CODES.get(code, Code.WORKER_FAILED))
                budget = evidence_io.result_budget(record)
                with _posix.directory(staging, (name,)) as directory:
                    if set(os.listdir(directory)) != {"scratch", "request.json", *evidence_io.FILES}:
                        raise JobError(Code.INVALID_EVIDENCE)
                    analysis = evidence_io.read_fixed(directory, evidence_io.ANALYSIS, budget)
                    features = evidence_io.read_fixed(directory, evidence_io.FEATURES, budget - len(analysis))
            return store.publish(lease, claim, analysis, features)
        except (JobError, IngestError, OSError) as error:
            if not guardian_reaped:
                raise JobError(Code.SUPERVISION_FAILED) from None
            with store._roots() as root, _posix.directory(root, ("staging",)) as staging:
                if _cleanup_pending(staging, claim.run_id):
                    raise JobError(Code.SUPERVISION_FAILED) from None
            if isinstance(error, IngestError):
                code = Code.SNAPSHOT_INVALID
            elif isinstance(error, OSError):
                code = Code.PUBLICATION_FAILED
            elif error.code == Code.RESULT_CORRUPT:
                code = Code.INVALID_EVIDENCE
            elif error.code in {Code.STALE_CLAIM, Code.STORE_BUSY}:
                raise
            else:
                code = error.code
            return store.fail(lease, claim, code)
        finally:
            if created and guardian_reaped:
                with store._roots() as root, _posix.directory(root, ("staging",)) as staging:
                    if not _cleanup_pending(staging, claim.run_id):
                        # Abandoned work is retained by reconciliation after process failure.
                        shutil.rmtree(name, dir_fd=staging, ignore_errors=True)
