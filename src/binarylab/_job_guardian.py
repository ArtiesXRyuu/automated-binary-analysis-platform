"""Linux subreaper for the fixed supervised analysis process."""

import ctypes
import os
import selectors
import signal
import stat
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path

from ._job_types import MAX_LOG, MAX_RAM, MAX_WORKSPACE, Code, JobError
from ._job_workspace import consume_capture

_CODE_ROOT = Path(__file__).resolve().parents[2 if __package__ == "src.binarylab" else 1]
# The launcher has no user-controlled import names or executable paths.
_GUARDIAN = f"import sys;sys.path.insert(0,sys.argv.pop(1));from {__package__}._job_guardian import main;sys.exit(main())"
_WORKER = f"import sys;sys.path.insert(0,sys.argv.pop(1));from {__package__}._job_worker import main;sys.exit(main())"
EXIT_CODES = {
    21: Code.SNAPSHOT_INVALID, 22: Code.JOB_TIMEOUT, 23: Code.LOG_LIMIT, 24: Code.WORKSPACE_LIMIT,
    25: Code.MEMORY_LIMIT, 26: Code.EXPORT_LIMIT, 27: Code.INVALID_EVIDENCE,
    28: Code.WORKER_FAILED, 29: Code.SUPERVISION_FAILED,
}
_CODES = {value: key for key, value in EXIT_CODES.items()}
_MAX_ENTRIES = 8192
_MAX_PROCESSES = 2048
_MAX_PROC_SCAN = 32768


def exit_code(code: Code) -> int:
    return _CODES.get(code, _CODES[Code.WORKER_FAILED])


def guardian_command(work: Path, deadline: float, supervisor: int, metrics_fd: int | None = None) -> list[str]:
    command = [sys.executable, "-I", "-B", "-c", _GUARDIAN, str(_CODE_ROOT), str(work), str(deadline), str(supervisor)]
    if metrics_fd is not None:
        command.append(str(metrics_fd))
    return command


def _subreaper() -> None:
    if sys.platform != "linux" or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise JobError(Code.SUPERVISION_FAILED)
    if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:
        raise JobError(Code.SUPERVISION_FAILED)


def _process(pid: int) -> tuple[int, int] | None:
    try:
        status = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    fields = status.rsplit(")", 1)[1].split()
    return int(fields[1]), int(fields[19])


def _descendants() -> dict[int, int]:
    # Some Linux procfs configurations omit task/*/children. The process
    # snapshot instead follows PPIDs and obtains start times for PID fencing.
    root = os.getpid()
    by_parent = {}
    with os.scandir("/proc") as processes:
        for index, item in enumerate(processes):
            if index >= _MAX_PROC_SCAN:
                raise JobError(Code.SUPERVISION_FAILED)
            if not item.name.isascii() or not item.name.isdecimal():
                continue
            pid = int(item.name)
            identity = _process(pid)
            if identity is not None:
                parent, start = identity
                by_parent.setdefault(parent, []).append((pid, start))
    stack = [root]
    children = {}
    while stack:
        parent = stack.pop()
        for child, start in by_parent.get(parent, ()):
            if child == root or child in children:
                continue
            children[child] = start
            stack.append(child)
            if len(children) > _MAX_PROCESSES:
                raise JobError(Code.SUPERVISION_FAILED)
    return children


def _rss(pids: dict[int, int]) -> int:
    pages = 0
    for pid in pids:
        with suppress(FileNotFoundError, ProcessLookupError):
            pages += int(Path(f"/proc/{pid}/statm").read_text(encoding="ascii").split()[1])
    return pages * os.sysconf("SC_PAGE_SIZE")


def _workspace_size(root: Path, maximum: int) -> None:
    entries = size = 0
    directories = [root]
    while directories:
        folder = directories.pop()
        try:
            current = os.scandir(folder)
        except FileNotFoundError:
            if folder == root:
                raise
            continue
        with current:
            for item in current:
                entries += 1
                if entries > _MAX_ENTRIES:
                    raise JobError(Code.WORKSPACE_LIMIT)
                try:
                    info = item.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISDIR(info.st_mode):
                    directories.append(item.path)
                elif stat.S_ISREG(info.st_mode):
                    size += max(info.st_size, info.st_blocks * 512)
                    if size > maximum:
                        raise JobError(Code.WORKSPACE_LIMIT)
                else:
                    raise JobError(Code.SUPERVISION_FAILED)


def _send(pid: int, start: int, sig: signal.Signals) -> None:
    try:
        handle = os.pidfd_open(pid)
        try:
            identity = _process(pid)
            if identity is not None and identity[1] == start and _owned(identity) and _process(pid) == identity:
                signal.pidfd_send_signal(handle, sig)
        finally:
            os.close(handle)
    except ProcessLookupError:
        pass


def _owned(identity: tuple[int, int]) -> bool:
    """Recheck the live ancestry of a pidfd target before signaling it."""
    guardian = os.getpid()
    for _ in range(_MAX_PROCESSES):
        parent, child_start = identity
        if parent == guardian:
            return True
        if parent <= 1:
            return False
        current = _process(parent)
        if current is None or current[1] > child_start:
            return False
        identity = current
    return False


def _children_reaped() -> bool:
    try:
        while os.waitpid(-1, os.WNOHANG)[0]:
            pass
    except ChildProcessError:
        return True
    return False


def _cleanup(child: subprocess.Popen) -> None:
    # Stop known descendants first. Repeat after reparenting to the subreaper
    # so separate process sessions get cleaned up as well.
    deadline = time.monotonic() + 5
    while True:
        child.poll()
        if child.returncode is not None and _children_reaped():
            return
        remaining = _descendants()
        if child.returncode is None and child.pid not in remaining:
            raise JobError(Code.SUPERVISION_FAILED)
        for pid, start in remaining.items():
            _send(pid, start, signal.SIGSTOP)
        for pid in reversed(remaining):
            _send(pid, remaining[pid], signal.SIGKILL)
        if time.monotonic() >= deadline:
            raise JobError(Code.SUPERVISION_FAILED)
        time.sleep(0.02)


def supervise(command: list[str], work: Path, deadline: float, supervisor: int, *,
              max_log=MAX_LOG, max_workspace=MAX_WORKSPACE, max_ram=MAX_RAM, metrics_fd=None) -> int:
    """Supervise a trusted, fixed child in this dedicated process."""
    _subreaper()
    marker = work / "supervisor.active"
    with marker.open("xb") as stream:
        stream.write(b"cleanup required\n")
        stream.flush()
        os.fsync(stream.fileno())
    work_fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    log_fd = os.memfd_create("binarylab-capture", os.MFD_CLOEXEC)
    peak = None
    try:
        os.write(log_fd, max_log.to_bytes(8, "little"))
        os.fsync(work_fd)
        if os.getppid() != supervisor:
            marker.unlink()
            os.fsync(work_fd)
            return exit_code(Code.SUPERVISION_FAILED)
        env = {"PATH": os.defpath, "LC_ALL": "C", "HOME": str(work), "TMPDIR": str(work / "scratch"),
               "BINARYLAB_CAPTURE_FD": str(log_fd)}
        try:
            child = subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, close_fds=True,
                                     pass_fds=(log_fd,))
        except OSError:
            marker.unlink()
            os.fsync(work_fd)
            return exit_code(Code.WORKER_FAILED)
        try:
            with child.stdout as stream, selectors.DefaultSelector() as selector:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise JobError(Code.JOB_TIMEOUT)
                    if os.getppid() != supervisor:
                        raise JobError(Code.SUPERVISION_FAILED)
                    rss = _rss(_descendants())
                    if metrics_fd is not None and rss:
                        peak = max(peak or 0, rss)
                    if rss > max_ram:
                        raise JobError(Code.MEMORY_LIMIT)
                    _workspace_size(work, max_workspace)
                    for key, _ in selector.select(min(0.05, remaining)):
                        with suppress(BlockingIOError):
                            chunk = os.read(key.fd, 65536)
                            if chunk:
                                consume_capture(log_fd, len(chunk))
                            if not chunk:
                                selector.unregister(key.fileobj)
                    code = child.poll()
                    if code is not None and not selector.get_map():
                        if not _children_reaped():
                            raise JobError(Code.SUPERVISION_FAILED)
                        return code
        finally:
            _cleanup(child)
            marker.unlink()
            os.fsync(work_fd)
    finally:
        if metrics_fd is not None and peak is not None:
            with suppress(OSError):
                os.pwrite(metrics_fd, peak.to_bytes(8, "little"), 0)
        os.close(log_fd)
        os.close(work_fd)


def main() -> int:
    if len(sys.argv) not in {4, 5}:
        return exit_code(Code.SUPERVISION_FAILED)
    try:
        work, deadline, owner = Path(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3])
        command = [sys.executable, "-I", "-B", "-c", _WORKER, str(_CODE_ROOT)]
        metrics_fd = int(sys.argv[4]) if len(sys.argv) == 5 else None
        return supervise(command, work, deadline, owner, metrics_fd=metrics_fd)
    except JobError as exc:
        return exit_code(exc.code)
    except OSError:
        return exit_code(Code.SUPERVISION_FAILED)
