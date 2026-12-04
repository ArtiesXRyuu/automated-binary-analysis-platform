"""Bounded subprocess transport for static analysis."""

import os
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import suppress
from enum import StrEnum
from pathlib import Path

from .._job_workspace import capture_budget_fd, consume_capture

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


def _read_output(streams, limit: int, deadline: float, guard: Callable[[], None] | None) -> tuple[bytes, bytes]:
    output = (bytearray(), bytearray())
    total = 0
    shared = capture_budget_fd.get()
    with selectors.DefaultSelector() as selector:
        for index, stream in enumerate(streams):
            if stream is not None:
                selector.register(stream, selectors.EVENT_READ, index)
        while selector.get_map():
            if guard is not None:
                guard()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WorkerError(WorkerCode.WORKER_TIMEOUT)
            ready = selector.select(min(0.1, remaining) if guard is not None else remaining)
            for key, _ in ready:
                chunk = os.read(key.fd, min(65536, limit - total + 1))
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if shared is not None:
                    consume_capture(shared, len(chunk))
                total += len(chunk)
                if total > limit:
                    raise WorkerError(WorkerCode.OUTPUT_LIMIT)
                output[key.data].extend(chunk)
    return bytes(output[0]), bytes(output[1])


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


def collect_output(process: subprocess.Popen, limit: int, seconds: int, *,
                   guard: Callable[[], None] | None = None) -> tuple[bytes, bytes, int]:
    """Drain piped streams within a shared byte cap and deadline, then reap the child."""
    streams = process.stdout, process.stderr
    try:
        deadline = time.monotonic() + seconds
        stdout, stderr = _read_output(streams, limit, deadline, guard)
        while True:
            remaining = max(0, deadline - time.monotonic())
            try:
                result = process.wait(timeout=min(0.1, remaining) if guard is not None else remaining)
                break
            except subprocess.TimeoutExpired:
                if guard is None or time.monotonic() >= deadline:
                    raise
                guard()
        if guard is not None:
            guard()
        return stdout, stderr, result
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
        for stream in streams:
            if stream is not None:
                stream.close()


def run_worker(
    script: Path, snapshot: int, digest: str, size: int, sections: int,
    records: int, limits: dict, *, extra_args: tuple[str, ...] = (),
) -> bytes:
    seconds = min(limits["job_seconds"], MAX_WORKER_SECONDS)
    output_limit = min(limits["report_bytes"], MAX_OUTPUT_BYTES)
    with tempfile.TemporaryDirectory(prefix="binarylab-metadata-") as cwd:
        try:
            process = subprocess.Popen(
                [sys.executable, "-I", "-B", str(script), str(size),
                 str(sections), str(records), str(seconds),
                 digest, *extra_args],
                stdin=snapshot, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=cwd,
                env={"LC_ALL": "C"}, start_new_session=True, close_fds=True,
            )
        except OSError:
            raise WorkerError(WorkerCode.WORKER_CRASH) from None
        output, _, result = collect_output(process, output_limit, seconds)
        failure = {
            2: WorkerCode.PARSER_FAILURE,
            3: WorkerCode.LIEF_INCOMPATIBLE,
            4: WorkerCode.SNAPSHOT_INTEGRITY,
            5: WorkerCode.WORKER_RESOURCE_UNAVAILABLE,
        }
        if result:
            raise WorkerError(failure.get(result, WorkerCode.WORKER_CRASH))
        return output


def run_reference(command: tuple[str, ...], fd: int | None, limit: int, *, seconds: int = 10) -> tuple[str, str, int]:
    """Run a fixed reference invocation on the pinned Linux snapshot descriptor."""
    args = (*command, f"/proc/self/fd/{fd}") if fd is not None else command
    try:
        process = subprocess.Popen(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            pass_fds=() if fd is None else (fd,), env={"LC_ALL": "C", "PATH": os.defpath},
            start_new_session=True, close_fds=True,
        )
        stdout, stderr, status = collect_output(process, limit, min(seconds, 10))
        if status:
            raise ValueError(f"REFERENCE_TOOL_EXIT_{status}")
        return stdout.decode("utf-8"), stderr.decode("utf-8"), status
    except WorkerError as error:
        raise ValueError("REFERENCE_" + error.code) from None
