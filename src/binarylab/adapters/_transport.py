"""Bounded subprocess transport for metadata workers."""

import os
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import suppress
from enum import StrEnum
from pathlib import Path

MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_WORKER_SECONDS = 30


class WorkerCode(StrEnum):
    PARSER_FAILURE = "PARSER_FAILURE"
    LIEF_INCOMPATIBLE = "LIEF_INCOMPATIBLE"
    SNAPSHOT_INTEGRITY = "SNAPSHOT_INTEGRITY_MISMATCH"
    WORKER_RESOURCE_UNAVAILABLE = "WORKER_RESOURCE_UNAVAILABLE"
    WORKER_TIMEOUT = "WORKER_TIMEOUT"
    WORKER_CRASH = "WORKER_CRASH"
    OUTPUT_LIMIT = "WORKER_OUTPUT_LIMIT"


class WorkerError(ValueError):
    def __init__(self, code: WorkerCode):
        self.code = code
        super().__init__(code.value)


def _read_output(process: subprocess.Popen, limit: int, deadline: float) -> bytes:
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise WorkerError(WorkerCode.WORKER_TIMEOUT)
            chunk = os.read(process.stdout.fileno(), min(65536, limit - len(output) + 1))
            if not chunk:
                return bytes(output)
            output.extend(chunk)
            if len(output) > limit:
                raise WorkerError(WorkerCode.OUTPUT_LIMIT)


def _kill_and_reap(process: subprocess.Popen) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        with suppress(OSError):
            process.kill()
    with suppress(subprocess.TimeoutExpired, OSError):
        process.wait(timeout=1)


def run_worker(
    script: Path, snapshot: int, digest: str, size: int, sections: int,
    records: int, limits: dict,
) -> bytes:
    seconds = min(limits["job_seconds"], MAX_WORKER_SECONDS)
    output_limit = min(limits["report_bytes"], MAX_OUTPUT_BYTES)
    with tempfile.TemporaryDirectory(prefix="binarylab-metadata-") as cwd:
        try:
            process = subprocess.Popen(
                [sys.executable, "-I", "-B", str(script), str(size),
                 str(sections), str(records), str(seconds),
                 digest],
                stdin=snapshot, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=cwd,
                env={"LC_ALL": "C"}, start_new_session=True, close_fds=True,
            )
        except OSError:
            raise WorkerError(WorkerCode.WORKER_CRASH) from None
        try:
            deadline = time.monotonic() + seconds
            output = _read_output(process, output_limit, deadline)
            result = process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            _kill_and_reap(process)
            raise WorkerError(WorkerCode.WORKER_TIMEOUT) from None
        except OSError:
            _kill_and_reap(process)
            raise WorkerError(WorkerCode.WORKER_CRASH) from None
        except BaseException:
            _kill_and_reap(process)
            raise
        finally:
            process.stdout.close()
        failure = {
            2: WorkerCode.PARSER_FAILURE,
            3: WorkerCode.LIEF_INCOMPATIBLE,
            4: WorkerCode.SNAPSHOT_INTEGRITY,
            5: WorkerCode.WORKER_RESOURCE_UNAVAILABLE,
        }
        if result:
            raise WorkerError(failure.get(result, WorkerCode.WORKER_CRASH))
        return output
