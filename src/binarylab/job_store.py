"""Transactional SQLite job lifecycle and committed result index."""

import fcntl
import json
import os
import sqlite3
import stat
from contextlib import closing, contextmanager
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from time import monotonic
from uuid import uuid4

from . import _job_evidence as evidence_io
from . import _posix
from ._job_schema import SCHEMA
from ._job_types import (
    MAX_INPUT,
    MAX_RESULTS,
    MAX_SECONDS,
    Code,
    JobError,
    canonical_run,
    utc_now,
)
from .config import ConfigError, config_sha256
from .errors import ErrorCode, IngestError
from .evidence import IngestionEvidence
from .ingest import (
    JOBS,
    SNAPSHOT,
    ingest_fixture,
    open_verified_snapshot,
    require_snapshot_approval,
)

_DIR = ("workspace", "job-store")
_TABLES = {"binaries", "runs", "submissions_rejected"}
_SELECT = """SELECT runs.*, binaries.size_bytes, binaries.format FROM runs
             JOIN binaries ON binaries.binary_id=runs.binary_id"""
_TERMINAL = {"SUCCESS", "PARTIAL", "FAILED", "TIMEOUT", "REJECTED"}
_FAILURES = {
    Code.SNAPSHOT_INVALID, Code.JOB_TIMEOUT, Code.LOG_LIMIT, Code.WORKSPACE_LIMIT, Code.MEMORY_LIMIT,
    Code.EXPORT_LIMIT, Code.INVALID_EVIDENCE, Code.WORKER_FAILED, Code.SUPERVISION_FAILED, Code.PUBLICATION_FAILED,
}


def _schema_objects(conn):
    return [tuple(row) for row in conn.execute("""SELECT type,name,tbl_name,sql FROM sqlite_master
               WHERE sql IS NOT NULL ORDER BY type,name""")]


def _create_schema(conn):
    statement = ""
    for line in SCHEMA.splitlines(keepends=True):
        statement += line
        if sqlite3.complete_statement(statement):
            conn.execute(statement)
            statement = ""


@lru_cache(maxsize=1)
def _expected_schema():
    with closing(sqlite3.connect(":memory:")) as conn:
        _create_schema(conn)
        return _schema_objects(conn)


@dataclass
class WorkerLease:
    store: "JobStore"
    fd: int


@dataclass(frozen=True)
class Claim:
    run_id: str
    token: str
    deadline: float


def _effective(config: dict) -> dict:
    config_sha256(config)
    limits = dict(config["limits"])
    for key, ceiling in (("file_bytes", MAX_INPUT), ("report_bytes", MAX_RESULTS), ("job_seconds", MAX_SECONDS),
                         ("functions", 5000), ("blocks", 20000), ("edges", 50000), ("instructions", 100000)):
        limits[key] = min(limits[key], ceiling)
    return {"limits": limits, "analysis": dict(config["analysis"])}


class JobStore:
    """Use the fixed private job store within an operator-owned checkout."""

    def __init__(self, repository: Path, *, max_active: int = 1, read_only: bool = False):
        if type(max_active) is not int or not 1 <= max_active <= 2:
            raise ValueError("invalid supervisor worker limit")
        self.repository = repository.absolute()
        self.path = self.repository.joinpath(*_DIR)
        self.max_active = max_active
        self.read_only = read_only
        if read_only:
            _posix.require_secure_io()
            with self.connection() as conn:
                if (conn.execute("PRAGMA user_version").fetchone()[0] != 1
                        or conn.execute("PRAGMA journal_mode").fetchone()[0] != "delete"
                        or _schema_objects(conn) != _expected_schema()):
                    raise JobError(Code.INCOMPATIBLE_DATABASE)
            return
        try:
            _posix.require_secure_io()
            with self._roots(create=True) as root:
                for dirname in ("results", "staging", "quarantine"):
                    with _posix.directory(root, (dirname,), create=True) as child:
                        self._private_directory(child)
                for name in ("index.sqlite3", "supervisor.lock"):
                    self._check_file(root, name, create=True)
                os.fsync(root)
        except (OSError, IngestError):
            raise JobError(Code.UNSAFE_STORE) from None
        self._initialize()

    @staticmethod
    def _private_directory(fd: int) -> None:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise JobError(Code.UNSAFE_STORE)

    @contextmanager
    def _roots(self, *, create=False):
        with _posix.repository(self.repository) as repo, _posix.directory(repo, _DIR, create=create) as root:
            self._private_directory(root)
            yield root

    @staticmethod
    def _check_file(root: int, name: str, *, create=False) -> None:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        if create:
            flags |= os.O_CREAT
        fd = os.open(name, flags, 0o600, dir_fd=root)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise JobError(Code.UNSAFE_STORE)
        finally:
            os.close(fd)

    @contextmanager
    def connection(self):
        with self._roots() as root:
            try:
                self._check_file(root, "index.sqlite3")
            except OSError:
                raise JobError(Code.UNSAFE_STORE) from None
            path = self.path / "index.sqlite3"
            target = path.as_uri() + "?mode=ro" if self.read_only else path
            with closing(sqlite3.connect(target, uri=self.read_only, timeout=0.25, isolation_level=None)) as conn:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("PRAGMA synchronous=FULL")
                yield conn

    @contextmanager
    def _transaction(self):
        try:
            with self.connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    yield conn
                    conn.commit()
                except BaseException:
                    conn.rollback()
                    raise
        except sqlite3.OperationalError as error:
            if ((getattr(error, "sqlite_errorcode", 0) or 0) & 255) in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
                raise JobError(Code.STORE_BUSY) from None
            raise

    def _initialize(self):
        with self._transaction() as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if mode != "delete" or version not in {0, 1} or (tables != _TABLES if version else bool(tables)):
                raise JobError(Code.INCOMPATIBLE_DATABASE)
            if version == 0:
                if _schema_objects(conn):
                    raise JobError(Code.INCOMPATIBLE_DATABASE)
                _create_schema(conn)
            elif _schema_objects(conn) != _expected_schema():
                raise JobError(Code.INCOMPATIBLE_DATABASE)

    @contextmanager
    def worker_lease(self):
        """Keep the shared supervisor lock held for the whole claim and process lifetime."""
        with self._supervisor_lock(fcntl.LOCK_SH) as fd:
            lease = WorkerLease(self, fd)
            try:
                yield lease
            finally:
                lease.fd = -1

    @contextmanager
    def _supervisor_lock(self, operation):
        with self._roots() as root:
            self._check_file(root, "supervisor.lock")
            fd = os.open("supervisor.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
            try:
                try:
                    fcntl.flock(fd, operation | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise JobError(Code.STORE_BUSY) from None
                yield fd
            finally:
                # Closing preserves the flock in a guardian that inherited this descriptor.
                os.close(fd)

    def _active(self, lease):
        if not isinstance(lease, WorkerLease) or lease.store is not self or lease.fd < 0:
            raise JobError(Code.STALE_CLAIM)

    def submit(self, fixture_id: str, config: dict, *, retry_of: str | None = None) -> str:
        if retry_of is not None:
            prior = self.lookup(retry_of)
            if prior is None or prior["status"] not in _TERMINAL or prior.get("fixture_id") != fixture_id:
                raise JobError(Code.INVALID_RUN_ID)
        try:
            if type(fixture_id) is not str or not 1 <= len(fixture_id) <= 96:
                raise JobError(Code.APPROVAL_REJECTED)
            config = _effective(config)
            config_json = evidence_io.json_bytes(config).decode("ascii")
            if len(config_json) > 16384:
                raise JobError(Code.INPUT_REJECTED)
            evidence = ingest_fixture(fixture_id, repository=self.repository, config=config)
            require_snapshot_approval(evidence, self.repository)
            with open_verified_snapshot(evidence, repository=self.repository, config=config) as fd:
                before = os.fstat(fd)
        except (ConfigError, IngestError, JobError) as error:
            approval = {ErrorCode.UNKNOWN_FIXTURE, ErrorCode.UNAUTHORIZED_FIXTURE, Code.APPROVAL_REJECTED}
            code = Code.APPROVAL_REJECTED if getattr(error, "code", None) in approval else Code.INPUT_REJECTED
            submission_id = str(uuid4())
            with self._transaction() as conn:
                conn.execute("INSERT INTO submissions_rejected VALUES (?, 'REJECTED', ?, ?)",
                             (submission_id, utc_now(), code))
            return submission_id
        with self._transaction() as conn:
            conn.execute("INSERT OR IGNORE INTO binaries VALUES (?, ?, ?)",
                         (evidence.binary_id, evidence.size_bytes, evidence.declared_format))
            original = conn.execute("SELECT size_bytes, format FROM binaries WHERE binary_id=?",
                                    (evidence.binary_id,)).fetchone()
            if tuple(original) != (evidence.size_bytes, evidence.declared_format):
                raise JobError(Code.INVALID_EVIDENCE)
            conn.execute("""INSERT INTO runs(run_id,binary_id,config_hash,config_json,fixture_id,
                         snapshot_dev,snapshot_ino,retry_of,status,created_utc) VALUES (?,?,?,?,?,?,?,?,'QUEUED',?)""",
                         (evidence.run_id, evidence.binary_id, evidence.config_sha256, config_json, fixture_id,
                          before.st_dev, before.st_ino, retry_of, utc_now()))
        return evidence.run_id

    def lookup(self, run_id: str):
        canonical_run(run_id)
        with self.connection() as conn:
            row = conn.execute(_SELECT + " WHERE run_id=?", (run_id,)).fetchone()
            if row is not None:
                return {key: value for key, value in dict(row).items() if key != "token"}
            rejected = conn.execute("SELECT * FROM submissions_rejected WHERE submission_id=?", (run_id,)).fetchone()
            return dict(rejected) if rejected else None

    def claim(self, lease: WorkerLease, *, run_id: str | None = None) -> Claim | None:
        self._active(lease)
        if run_id is not None:
            canonical_run(run_id)
        with self._transaction() as conn:
            queued = conn.execute(
                """SELECT run_id,config_json FROM runs WHERE status='QUEUED' AND (? IS NULL OR run_id=?)
                   ORDER BY created_utc,run_id LIMIT 1""", (run_id, run_id)).fetchone()
            if queued is None:
                return None
            config = json.loads(queued["config_json"])
            running = conn.execute("SELECT config_json FROM runs WHERE status='RUNNING'").fetchall()
            limit = min([self.max_active, config["limits"]["workers"]] +
                        [json.loads(item[0])["limits"]["workers"] for item in running])
            if len(running) >= limit:
                return None
            token = uuid4().hex
            deadline = monotonic() + config["limits"]["job_seconds"]
            changed = conn.execute("""UPDATE runs SET status='RUNNING', claimed_utc=?, token=?
                                      WHERE run_id=? AND status='QUEUED'""", (utc_now(), token, queued["run_id"]))
            if changed.rowcount != 1:
                raise JobError(Code.STALE_CLAIM)
            return Claim(queued["run_id"], token, deadline)

    @staticmethod
    def _claimed(conn, claim):
        canonical_run(claim.run_id)
        row = conn.execute(_SELECT + " WHERE run_id=? AND status='RUNNING' AND token=?",
                           (claim.run_id, claim.token)).fetchone()
        if row is None:
            raise JobError(Code.STALE_CLAIM)
        return dict(row)

    def _descriptor(self, lease, claim):
        self._active(lease)
        with self.connection() as conn:
            return self._claimed(conn, claim)

    @staticmethod
    def _deadline(claim):
        if monotonic() >= claim.deadline:
            raise JobError(Code.JOB_TIMEOUT)

    def publish(self, lease: WorkerLease, claim: Claim, analysis: bytes, features: bytes) -> dict:
        self._active(lease)
        self._deadline(claim)
        record = self._descriptor(lease, claim)
        with verified_input(self.repository, record):
            status = evidence_io.validate_pair(analysis, features, record, evidence_io.result_budget(record))
        self._deadline(claim)
        with (self._roots() as root, _posix.directory(root, ("staging",)) as staging,
              self._transaction() as conn):
            record = self._claimed(conn, claim)
            if _cleanup_pending(staging, claim.run_id):
                raise JobError(Code.SUPERVISION_FAILED)
            self._deadline(claim)
            elapsed = json.loads(record["config_json"])["limits"]["job_seconds"] - (claim.deadline - monotonic())
            result_hash = evidence_io.publish_bundle(root, record, analysis, features, max(0, int(elapsed * 1000)))
            with verified_input(self.repository, record):
                pass
            self._deadline(claim)
            conn.execute("UPDATE runs SET status=?, completed_utc=?, result_hash=?, token=NULL WHERE run_id=?",
                         (status, utc_now(), result_hash, claim.run_id))
            self._deadline(claim)
        return self.lookup(claim.run_id)

    def fail(self, lease: WorkerLease, claim: Claim, code: Code) -> dict:
        self._active(lease)
        if code not in _FAILURES:
            raise ValueError("invalid terminal reason")
        status = "TIMEOUT" if code == Code.JOB_TIMEOUT else "REJECTED" if code == Code.SNAPSHOT_INVALID else "FAILED"
        with (self._roots() as root, _posix.directory(root, ("staging",)) as staging,
              self._transaction() as conn):
            self._claimed(conn, claim)
            if _cleanup_pending(staging, claim.run_id):
                raise JobError(Code.SUPERVISION_FAILED)
            conn.execute("UPDATE runs SET status=?, completed_utc=?, reason_code=?, token=NULL WHERE run_id=?",
                         (status, utc_now(), code, claim.run_id))
        return self.lookup(claim.run_id)

    def read_result(self, run_id: str):
        record = self.lookup(run_id)
        if record is None or record["status"] not in _TERMINAL:
            raise JobError(Code.RESULT_UNAVAILABLE)
        failure = {"FAILED": Code.RESULT_FAILED, "TIMEOUT": Code.RESULT_TIMEOUT, "REJECTED": Code.RESULT_REJECTED}
        if record["status"] in failure:
            raise JobError(failure[record["status"]])
        with self._roots() as root:
            return evidence_io.read_bundle(root, record)

    def reconcile(self) -> dict[str, int]:
        """Fence abandoned attempts and quarantine evidence under exclusive supervision."""
        stats = {"recovered": 0, "quarantined": 0, "cleanup_unconfirmed": 0}
        with (
            self._supervisor_lock(fcntl.LOCK_EX),
            self._roots() as root,
            self._transaction() as conn,
            _posix.directory(root, ("staging",)) as staging,
            _posix.directory(root, ("results",)) as results,
            _posix.directory(root, ("quarantine",)) as quarantine,
        ):
            protected = set()
            for row in conn.execute("SELECT run_id FROM runs WHERE status='RUNNING'").fetchall():
                run_id = canonical_run(row[0])
                if _cleanup_pending(staging, run_id):
                    protected.add(run_id)
                    stats["cleanup_unconfirmed"] += 1
                    continue
                conn.execute("""UPDATE runs SET status='FAILED', completed_utc=?, reason_code=?, token=NULL
                                WHERE run_id=? AND status='RUNNING'""", (utc_now(), Code.FAILED_RECOVERED, run_id))
                stats["recovered"] += 1
            for name in sorted(os.listdir(results)):
                if name in protected:
                    continue
                row = conn.execute(_SELECT + " WHERE run_id=? AND status IN ('SUCCESS','PARTIAL')", (name,)).fetchone()
                if row is not None:
                    try:
                        evidence_io.read_bundle(root, dict(row))
                        continue
                    except JobError:
                        pass
                evidence_io.quarantine_entry(results, name, quarantine, "result")
                stats["quarantined"] += 1
            for name in sorted(os.listdir(staging)):
                if any(name == "work-" + active or name.startswith("bundle-" + active + "-")
                       for active in protected):
                    continue
                evidence_io.quarantine_entry(staging, name, quarantine, "staging")
                stats["quarantined"] += 1
            for fd in (results, staging, quarantine):
                os.fsync(fd)
        return stats


@contextmanager
def verified_input(repository: Path, record: dict):
    config = json.loads(record["config_json"])
    run_id = canonical_run(record["run_id"])
    if config_sha256(config) != record["config_hash"]:
        raise JobError(Code.SNAPSHOT_INVALID)
    snapshot = IngestionEvidence(run_id, record["binary_id"], record["config_hash"], record["fixture_id"],
                                 record["size_bytes"], record["format"], "x86_64",
                                 repository.joinpath(*JOBS, run_id, SNAPSHOT))
    require_snapshot_approval(snapshot, repository)
    with open_verified_snapshot(snapshot, repository=repository, config=config) as fd:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != (record["snapshot_dev"], record["snapshot_ino"]):
            raise JobError(Code.SNAPSHOT_INVALID)
        yield snapshot, config



def _cleanup_pending(staging: int, run_id: str) -> bool:
    name = "work-" + canonical_run(run_id)
    if name not in os.listdir(staging):
        return False
    try:
        with _posix.directory(staging, (name,)) as work:
            try:
                os.stat("supervisor.active", dir_fd=work, follow_symlinks=False)
                return True
            except FileNotFoundError:
                return False
    except IngestError:
        return True
