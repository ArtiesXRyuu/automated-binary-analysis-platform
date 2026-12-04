"""Internal workspace and shared capture budget for supervised analysis."""

import os
from contextvars import ContextVar

from ._job_types import Code, JobError

analysis_temp_root = ContextVar("analysis_temp_root", default="/tmp")
capture_budget_fd = ContextVar("capture_budget_fd", default=None)


def consume_capture(fd: int, size: int) -> None:
    """Atomically debit one anonymous counter shared across trusted processes."""
    import fcntl

    fcntl.lockf(fd, fcntl.LOCK_EX)
    try:
        value = os.pread(fd, 8, 0)
        if len(value) != 8:
            raise JobError(Code.SUPERVISION_FAILED)
        remaining = int.from_bytes(value, "little")
        if size > remaining:
            raise JobError(Code.LOG_LIMIT)
        if os.pwrite(fd, (remaining - size).to_bytes(8, "little"), 0) != 8:
            raise JobError(Code.SUPERVISION_FAILED)
    finally:
        fcntl.lockf(fd, fcntl.LOCK_UN)
