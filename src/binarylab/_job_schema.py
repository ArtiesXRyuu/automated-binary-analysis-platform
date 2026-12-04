"""SQLite job schema and lifecycle constraints."""

SCHEMA = """
CREATE TABLE binaries (
    binary_id TEXT PRIMARY KEY CHECK(length(binary_id)=71 AND substr(binary_id,1,7)='sha256:'
        AND substr(binary_id,8) NOT GLOB '*[^0-9a-f]*'),
    size_bytes INTEGER NOT NULL CHECK(size_bytes BETWEEN 1 AND 16777216),
    format TEXT NOT NULL CHECK(format IN ('ELF64','PE64'))
) STRICT;

CREATE TABLE runs (
    run_id TEXT PRIMARY KEY CHECK(length(run_id)=36 AND run_id NOT GLOB '*[^0-9a-f-]*'),
    binary_id TEXT NOT NULL REFERENCES binaries(binary_id),
    config_hash TEXT NOT NULL CHECK(length(config_hash)=64 AND config_hash NOT GLOB '*[^0-9a-f]*'),
    config_json TEXT NOT NULL CHECK(length(config_json)<=16384),
    fixture_id TEXT NOT NULL CHECK(length(fixture_id) BETWEEN 1 AND 96),
    snapshot_dev INTEGER NOT NULL CHECK(snapshot_dev >= 0),
    snapshot_ino INTEGER NOT NULL CHECK(snapshot_ino >= 0),
    retry_of TEXT REFERENCES runs(run_id) CHECK(retry_of IS NULL OR retry_of<>run_id),
    status TEXT NOT NULL CHECK(status IN ('QUEUED','RUNNING','SUCCESS','PARTIAL','FAILED','TIMEOUT','REJECTED')),
    created_utc TEXT NOT NULL,
    claimed_utc TEXT,
    completed_utc TEXT,
    token TEXT UNIQUE,
    result_hash TEXT CHECK(result_hash IS NULL OR (length(result_hash)=64 AND result_hash NOT GLOB '*[^0-9a-f]*')),
    reason_code TEXT CHECK(reason_code IN ('SNAPSHOT_INVALID','JOB_TIMEOUT','LOG_LIMIT','WORKSPACE_LIMIT',
        'MEMORY_LIMIT','EXPORT_LIMIT','INVALID_EVIDENCE','WORKER_FAILED','SUPERVISION_FAILED',
        'PUBLICATION_FAILED','FAILED_RECOVERED')),
    CHECK(
        (status='QUEUED' AND claimed_utc IS NULL AND completed_utc IS NULL AND token IS NULL
            AND result_hash IS NULL AND reason_code IS NULL)
        OR (status='RUNNING' AND claimed_utc IS NOT NULL AND completed_utc IS NULL AND token IS NOT NULL
            AND length(token)=32 AND token NOT GLOB '*[^0-9a-f]*' AND result_hash IS NULL AND reason_code IS NULL)
        OR (status IN ('SUCCESS','PARTIAL') AND claimed_utc IS NOT NULL AND completed_utc IS NOT NULL
            AND token IS NULL AND result_hash IS NOT NULL AND reason_code IS NULL)
        OR (status IN ('FAILED','TIMEOUT','REJECTED') AND claimed_utc IS NOT NULL AND completed_utc IS NOT NULL
            AND token IS NULL AND result_hash IS NULL AND reason_code IS NOT NULL)
    )
) STRICT;

CREATE TABLE submissions_rejected (
    submission_id TEXT PRIMARY KEY CHECK(length(submission_id)=36 AND submission_id NOT GLOB '*[^0-9a-f-]*'),
    status TEXT NOT NULL CHECK(status='REJECTED'),
    created_utc TEXT NOT NULL,
    reason_code TEXT NOT NULL CHECK(reason_code IN ('APPROVAL_REJECTED','INPUT_REJECTED'))
) STRICT;

CREATE INDEX runs_by_binary ON runs(binary_id, created_utc, run_id);
CREATE INDEX runs_by_status ON runs(status, created_utc, run_id);

CREATE TRIGGER runs_insert_queued BEFORE INSERT ON runs
WHEN NEW.status <> 'QUEUED' OR (NEW.retry_of IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM runs WHERE run_id=NEW.retry_of
      AND status IN ('SUCCESS','PARTIAL','FAILED','TIMEOUT','REJECTED')
))
BEGIN
    SELECT RAISE(ABORT, 'invalid job insertion');
END;

CREATE TRIGGER runs_transition BEFORE UPDATE ON runs
WHEN NEW.run_id IS NOT OLD.run_id OR NEW.binary_id IS NOT OLD.binary_id OR NEW.config_hash IS NOT OLD.config_hash
    OR NEW.config_json IS NOT OLD.config_json OR NEW.fixture_id IS NOT OLD.fixture_id
    OR NEW.snapshot_dev IS NOT OLD.snapshot_dev OR NEW.snapshot_ino IS NOT OLD.snapshot_ino
    OR NEW.retry_of IS NOT OLD.retry_of OR NEW.created_utc IS NOT OLD.created_utc
    OR NOT ((OLD.status='QUEUED' AND NEW.status='RUNNING')
        OR (OLD.status='RUNNING' AND NEW.status IN ('SUCCESS','PARTIAL','FAILED','TIMEOUT','REJECTED')
            AND NEW.claimed_utc IS OLD.claimed_utc))
BEGIN
    SELECT RAISE(ABORT, 'invalid job transition');
END;

CREATE TRIGGER runs_no_delete BEFORE DELETE ON runs
BEGIN
    SELECT RAISE(ABORT, 'job history is immutable');
END;

CREATE TRIGGER binaries_no_update BEFORE UPDATE ON binaries
BEGIN
    SELECT RAISE(ABORT, 'binary identity is immutable');
END;

CREATE TRIGGER rejected_no_update BEFORE UPDATE ON submissions_rejected
BEGIN
    SELECT RAISE(ABORT, 'submission history is immutable');
END;

CREATE TRIGGER rejected_no_delete BEFORE DELETE ON submissions_rejected
BEGIN
    SELECT RAISE(ABORT, 'submission history is immutable');
END;

PRAGMA user_version=1;
"""
