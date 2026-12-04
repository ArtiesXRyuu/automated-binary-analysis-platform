"""Shared internal job identities and failure codes."""

from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID

MAX_RESULTS = 32 * 1024 * 1024
MAX_INPUT = 16 * 1024 * 1024
MAX_LOG = 4 * 1024 * 1024
MAX_WORKSPACE = 256 * 1024 * 1024
MAX_RAM = 4 * 1024 * 1024 * 1024
MAX_SECONDS = 300


class Code(StrEnum):
    APPROVAL_REJECTED = "APPROVAL_REJECTED"
    INPUT_REJECTED = "INPUT_REJECTED"
    SNAPSHOT_INVALID = "SNAPSHOT_INVALID"
    JOB_TIMEOUT = "JOB_TIMEOUT"
    LOG_LIMIT = "LOG_LIMIT"
    WORKSPACE_LIMIT = "WORKSPACE_LIMIT"
    MEMORY_LIMIT = "MEMORY_LIMIT"
    EXPORT_LIMIT = "EXPORT_LIMIT"
    INVALID_EVIDENCE = "INVALID_EVIDENCE"
    WORKER_FAILED = "WORKER_FAILED"
    SUPERVISION_FAILED = "SUPERVISION_FAILED"
    PUBLICATION_FAILED = "PUBLICATION_FAILED"
    FAILED_RECOVERED = "FAILED_RECOVERED"
    INVALID_RUN_ID = "INVALID_RUN_ID"
    STALE_CLAIM = "STALE_CLAIM"
    STORE_BUSY = "STORE_BUSY"
    INCOMPATIBLE_DATABASE = "INCOMPATIBLE_DATABASE"
    UNSAFE_STORE = "UNSAFE_STORE"
    RESULT_UNAVAILABLE = "RESULT_UNAVAILABLE"
    RESULT_CORRUPT = "RESULT_CORRUPT"
    RESULT_FAILED = "RESULT_FAILED"
    RESULT_TIMEOUT = "RESULT_TIMEOUT"
    RESULT_REJECTED = "RESULT_REJECTED"


class JobError(ValueError):
    """A sanitized internal job error."""

    def __init__(self, code: Code):
        self.code = code
        super().__init__(code.value)


def canonical_run(value: str) -> str:
    try:
        if type(value) is str and len(value) == 36:
            parsed = UUID(value)
            if parsed.version == 4 and str(parsed) == value:
                return value
    except ValueError:
        pass
    raise JobError(Code.INVALID_RUN_ID)


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
