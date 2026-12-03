"""Internal Linux entry point for fixture-ID ingestion and snapshot integrity."""

import hashlib
import hmac
import os
import re
import stat
from contextlib import ExitStack, contextmanager
from pathlib import Path
from uuid import UUID, uuid4

from . import _posix
from .config import ConfigError, config_sha256
from .errors import ErrorCode, IngestError
from .evidence import IngestionEvidence
from .manifest import ApprovedFixture, load_fixture

JOBS = ("workspace", "jobs")
SNAPSHOT = "snapshot.bin"
_TEMPORARY = ".snapshot.pending"
_CLEANUP_NOTE = "Snapshot cleanup was incomplete. Inspect the private job by its run ID."


def _measure(fd: int, limit: int, output=None) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    while data := _posix.read_chunk(fd, min(_posix.CHUNK_BYTES, limit - size + 1)):
        size += len(data)
        if size > limit:
            raise IngestError(ErrorCode.FILE_LIMIT_EXCEEDED)
        if output is not None and output.write(data) != len(data):
            raise OSError("short snapshot write")
        digest.update(data)
    return size, digest.hexdigest()


def _publish(jobs: int, run_id: str, source: int, before: os.stat_result,
             approved: ApprovedFixture, limit: int) -> tuple[int, str]:
    created = False
    try:
        os.mkdir(run_id, 0o700, dir_fd=jobs)
        created = True
        os.fsync(jobs)
        return _write_snapshot(jobs, run_id, source, before, approved, limit)
    except BaseException as error:
        failure = (IngestError(ErrorCode.SNAPSHOT_PUBLICATION_FAILED)
                   if isinstance(error, OSError) else error)
        if created:
            try:
                os.rmdir(run_id, dir_fd=jobs)
            except OSError:
                if _CLEANUP_NOTE not in getattr(failure, "__notes__", ()):
                    failure.add_note(_CLEANUP_NOTE)
        if failure is error:
            raise
        raise failure from None


def _write_snapshot(jobs: int, run_id: str, source: int, before: os.stat_result,
                    approved: ApprovedFixture, limit: int) -> tuple[int, str]:
    with _posix.directory(jobs, (run_id,)) as job:
        pending = published = False
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(_TEMPORARY, flags, 0o600, dir_fd=job)
            pending = True
            try:
                with os.fdopen(fd, "wb", closefd=False) as output:
                    size, digest = _measure(source, limit, output)
                    if size != approved.size_bytes or not _posix.unchanged(source, before, size):
                        raise IngestError(ErrorCode.SIZE_MISMATCH)
                    if not hmac.compare_digest(digest, approved.sha256):
                        raise IngestError(ErrorCode.HASH_MISMATCH)
                    output.flush()
                    os.fchmod(fd, 0o400)
                    os.fsync(fd)
            finally:
                os.close(fd)
            os.link(_TEMPORARY, SNAPSHOT, src_dir_fd=job, dst_dir_fd=job, follow_symlinks=False)
            published = True
            os.unlink(_TEMPORARY, dir_fd=job)
            pending = False
            os.fsync(job)
            return size, digest
        except BaseException as error:
            failure = (IngestError(ErrorCode.SNAPSHOT_PUBLICATION_FAILED)
                       if isinstance(error, OSError) else error)
            for name, owned in ((SNAPSHOT, published), (_TEMPORARY, pending)):
                if owned:
                    try:
                        os.unlink(name, dir_fd=job)
                    except OSError:
                        if _CLEANUP_NOTE not in getattr(failure, "__notes__", ()):
                            failure.add_note(_CLEANUP_NOTE)
            if failure is error:
                raise
            raise failure from None


def ingest_fixture(fixture_id: str, *, repository: Path, config: dict) -> IngestionEvidence:
    """Ingest a fixture ID from the approved manifest in an operator-owned checkout."""
    run_id = str(uuid4())
    try:
        _posix.require_secure_io()
        config_digest = config_sha256(config)
        limit = config["limits"]["file_bytes"]
        with _posix.repository(repository) as root:
            approved = load_fixture(root, fixture_id)
            if (approved.format not in config["analysis"]["allowed_formats"]
                    or approved.architecture not in config["analysis"]["allowed_arch"]):
                raise IngestError(ErrorCode.UNAUTHORIZED_FIXTURE)
            with _posix.regular_file(root, approved.path) as (source, before):
                if before.st_size > limit or approved.size_bytes > limit:
                    raise IngestError(ErrorCode.FILE_LIMIT_EXCEEDED)
                if before.st_size != approved.size_bytes:
                    raise IngestError(ErrorCode.SIZE_MISMATCH)
                with _posix.directory(root, JOBS, create=True) as jobs:
                    size, digest = _publish(jobs, run_id, source, before, approved, limit)
    except ConfigError:
        raise IngestError(ErrorCode.INVALID_CONFIGURATION, run_id=run_id) from None
    except IngestError as error:
        error.run_id = run_id
        raise
    except OSError:
        raise IngestError(ErrorCode.READ_FAILED, run_id=run_id) from None
    return IngestionEvidence(
        run_id, "sha256:" + digest, config_digest, fixture_id, size,
        approved.format, approved.architecture, repository.absolute().joinpath(*JOBS, run_id, SNAPSHOT),
    )


def require_snapshot_approval(evidence: IngestionEvidence, repository: Path) -> ApprovedFixture:
    """Match an existing snapshot's identity to the current trusted manifest."""
    if not isinstance(evidence.fixture_id, str):
        raise IngestError(ErrorCode.SNAPSHOT_INTEGRITY_MISMATCH)
    with _posix.repository(repository) as root:
        approved = load_fixture(root, evidence.fixture_id)
    if (
        approved.size_bytes != evidence.size_bytes
        or "sha256:" + approved.sha256 != evidence.binary_id
        or approved.format != evidence.declared_format
        or approved.architecture != evidence.declared_architecture
    ):
        raise IngestError(ErrorCode.SNAPSHOT_INTEGRITY_MISMATCH)
    return approved


def verify_snapshot(evidence: IngestionEvidence, *, repository: Path, config: dict) -> None:
    """Verify the bounded bytes at the canonical job path against recorded evidence."""
    with open_verified_snapshot(evidence, repository=repository, config=config):
        pass


@contextmanager
def open_verified_snapshot(
    evidence: IngestionEvidence, *, repository: Path, config: dict, output=None,
):
    """Yield the verified read-only descriptor at offset zero; close it on exit."""
    _posix.require_secure_io()
    verified_run_id = None
    with ExitStack() as stack:
        try:
            if not isinstance(evidence.run_id, str) or len(evidence.run_id) != 36:
                raise ValueError("invalid run ID")
            run_id = UUID(evidence.run_id)
            if run_id.version != 4 or str(run_id) != evidence.run_id:
                raise ValueError("invalid run ID")
            verified_run_id = str(run_id)
            config_digest = config_sha256(config)
            limit = config["limits"]["file_bytes"]
            if (
                type(evidence.size_bytes) is not int
                or not 1 <= evidence.size_bytes <= limit
                or evidence.config_sha256 != config_digest
                or not isinstance(evidence.binary_id, str)
                or re.fullmatch(r"sha256:[0-9a-f]{64}", evidence.binary_id) is None
            ):
                raise ValueError("invalid snapshot evidence")
            canonical = repository.absolute().joinpath(*JOBS, evidence.run_id, SNAPSHOT)
            if canonical != evidence.snapshot_path:
                raise ValueError("invalid snapshot path")
            root = stack.enter_context(_posix.repository(repository))
            job = stack.enter_context(_posix.directory(root, (*JOBS, evidence.run_id)))
            fd, before = stack.enter_context(_posix.regular_file(job, (SNAPSHOT,)))
            if (
                before.st_size != evidence.size_bytes
                or stat.S_IMODE(os.fstat(job).st_mode) != 0o700
                or stat.S_IMODE(before.st_mode) != 0o400
            ):
                raise ValueError("invalid snapshot size or permissions")
            size, digest = _measure(fd, evidence.size_bytes, output)
            if not _posix.unchanged(fd, before, size) or not hmac.compare_digest(
                "sha256:" + digest, evidence.binary_id
            ):
                raise ValueError("invalid snapshot digest")
            os.lseek(fd, 0, os.SEEK_SET)
        except ConfigError:
            raise IngestError(ErrorCode.INVALID_CONFIGURATION, run_id=verified_run_id) from None
        except (ValueError, OSError, IngestError):
            raise IngestError(ErrorCode.SNAPSHOT_INTEGRITY_MISMATCH, run_id=verified_run_id) from None
        yield fd
