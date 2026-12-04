"""Trusted headless launcher, job protection and output budgets."""

import hashlib
import os
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from .._resources import data_file
from ._transport import MAX_OUTPUT_BYTES, WorkerError, _kill_and_reap, collect_output

GHIDRA_VERSION = "12.2"
JAVA_RUNTIME = "25.0.5.1+2-LTS"
MAX_FUNCTIONS = 5000
MAX_EXPORT_BYTES = 4 * 1024 * 1024
MAX_EXPORT_RECORD_BYTES = 64 * 1024
MAX_PROJECT_BYTES = 256 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_DISK_ENTRIES = 4096
MAX_ADDRESS_SPACE = 4 * 1024 * 1024 * 1024
HEAP_MIB = 768
MAX_ANALYSIS_SECONDS = 120
_EXPORTER = data_file("ghidra_scripts", "ExportFunctions.java")
_PRLIMIT = Path("/usr/bin/prlimit")


class GhidraError(ValueError):
    """A sanitized Ghidra analysis failure."""


def _properties(path: Path) -> dict[str, str]:
    with path.open("rt", encoding="utf-8") as stream:
        text = stream.read(16385)
    if len(text) > 16384:
        raise GhidraError("GHIDRA_INCOMPATIBLE_TOOLCHAIN")
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))


@dataclass(frozen=True)
class GhidraToolchain:
    """Operator-provisioned, previously archive-verified local installations."""

    ghidra_home: Path
    java_home: Path

    def validate(self) -> None:
        if os.pathsep in str(self.java_home):
            raise GhidraError("GHIDRA_UNTRUSTED_INSTALLATION")
        try:
            trusted = (self.ghidra_home, self.java_home, self.ghidra_home / "support/analyzeHeadless",
                       self.java_home / "bin/java", self.java_home / "bin/javac", _EXPORTER)
            for path in trusted:
                info = path.lstat()
                if (not path.is_absolute() or stat.S_ISLNK(info.st_mode)
                        or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022):
                    raise GhidraError("GHIDRA_UNTRUSTED_INSTALLATION")
            if not _PRLIMIT.is_file() or not os.access(_PRLIMIT, os.X_OK) or os.access(_PRLIMIT, os.W_OK):
                raise GhidraError("GHIDRA_RESOURCE_CONTROL_UNAVAILABLE")
            app = _properties(self.ghidra_home / "Ghidra/application.properties")
            release = _properties(self.java_home / "release")
        except OSError:
            raise GhidraError("GHIDRA_TOOLCHAIN_UNAVAILABLE") from None
        if (app.get("application.version") != GHIDRA_VERSION or app.get("application.java.min") != "25"
                or release.get("JAVA_RUNTIME_VERSION") != f'"{JAVA_RUNTIME}"'
                or release.get("IMPLEMENTOR") != '"Eclipse Adoptium"'):
            raise GhidraError("GHIDRA_INCOMPATIBLE_TOOLCHAIN")


def _disk_guard(directory: Path, maximum: int = MAX_PROJECT_BYTES) -> None:
    pending = [directory]
    size = count = 0
    while pending:
        path = pending.pop()
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            continue
        try:
            with os.scandir(fd) as entries:
                for entry in entries:
                    count += 1
                    if count > MAX_DISK_ENTRIES:
                        raise GhidraError("GHIDRA_PROJECT_DISK_LIMIT")
                    try:
                        before = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if stat.S_ISDIR(before.st_mode):
                        pending.append(path / entry.name)
                    elif stat.S_ISREG(before.st_mode):
                        size += max(before.st_size, before.st_blocks * 512)
                        if size > maximum:
                            raise GhidraError("GHIDRA_PROJECT_DISK_LIMIT")
        finally:
            os.close(fd)


def _input_identity(path: Path, size: int, digest: str) -> os.stat_result:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_mode & 0o777 != 0o400 or before.st_size != size:
                raise GhidraError("GHIDRA_COPY_INTEGRITY_MISMATCH")
            data = stream.read(size + 1)
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise GhidraError("GHIDRA_COPY_INTEGRITY_MISMATCH")
        if not os.path.samestat(before, path.lstat()):
            raise GhidraError("GHIDRA_COPY_INTEGRITY_MISMATCH")
        return before
    except OSError:
        raise GhidraError("GHIDRA_COPY_INTEGRITY_MISMATCH") from None


def _export_bytes(path: Path, limit: int, logs: bytes) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        detail = b"compile" in logs.lower() and b"error" in logs.lower()
        raise GhidraError("GHIDRA_SCRIPT_COMPILE_FAILURE" if detail else "GHIDRA_INCOMPLETE_EXPORT") from None
    except OSError:
        raise GhidraError("GHIDRA_INVALID_EXPORT") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
            raise GhidraError("GHIDRA_INVALID_EXPORT")
        if info.st_size > limit:
            raise GhidraError("GHIDRA_EXPORT_LIMIT")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise GhidraError("GHIDRA_EXPORT_LIMIT")
    if len(data) != info.st_size or not os.path.samestat(info, path.lstat()):
        raise GhidraError("GHIDRA_INVALID_EXPORT")
    return data


def _stage_exporter(destination: Path) -> None:
    """Read the reviewed source through a safe descriptor and create the only job script."""
    try:
        fd = os.open(_EXPORTER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                    or info.st_mode & 0o022 or not 0 < info.st_size <= MAX_EXPORT_RECORD_BYTES):
                raise GhidraError("GHIDRA_UNTRUSTED_EXPORTER")
            data = source.read(MAX_EXPORT_RECORD_BYTES + 1)
            if len(data) != info.st_size or os.fstat(fd).st_mtime_ns != info.st_mtime_ns:
                raise GhidraError("GHIDRA_UNTRUSTED_EXPORTER")
        with destination.open("xb") as script:
            script.write(data)
            os.fchmod(script.fileno(), 0o400)
    except OSError:
        raise GhidraError("GHIDRA_UNTRUSTED_EXPORTER") from None


def _headless(command, job: Path, env: dict, log_limit: int, seconds: int) -> tuple[bytes, int, int]:
    start = time.monotonic()
    try:
        process = subprocess.Popen(
            command, cwd=job, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, start_new_session=True,
        )
        stdout, stderr, exit_status = collect_output(process, log_limit, seconds, guard=lambda: _disk_guard(job))
    except WorkerError as error:
        raise GhidraError("GHIDRA_" + error.code) from None
    except OSError:
        raise GhidraError("GHIDRA_LAUNCH_FAILED") from None
    # Stop residual children before validating any output from the foreground invocation.
    _kill_and_reap(process)
    if exit_status != 0:
        raise GhidraError("GHIDRA_PROCESS_FAILED")
    _disk_guard(job)
    return stdout + stderr, exit_status, round((time.monotonic() - start) * 1000)


def _available_cpus() -> int:
    count = min(2, len(os.sched_getaffinity(0)))
    try:
        limit, period = Path("/sys/fs/cgroup/cpu.max").read_text(encoding="ascii").split()
        if limit != "max":
            count = min(count, max(1, int(limit) // int(period)))
    except (OSError, ValueError, ZeroDivisionError):
        pass
    return count


def run_export(toolchain: GhidraToolchain, job: Path, data: bytes, digest: str, format_name: str,
               ranges: list[tuple[int, int]], limits: dict, *, cfg: bool = False,
               xrefs: bool = False) -> tuple[bytes, dict]:
    export_limit = min(limits["report_bytes"], MAX_EXPORT_BYTES)
    if not export_limit:
        raise GhidraError("GHIDRA_EXPORT_LIMIT")
    target = job / "verified-input"
    with target.open("xb") as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), 0o400)
    original = _input_identity(target, len(data), digest)
    project, scripts, home, temporary = (job / name for name in ("project", "scripts", "home", "tmp"))
    for directory in (project, scripts, home, temporary):
        directory.mkdir(mode=0o700)
    script = scripts / _EXPORTER.name
    _stage_exporter(script)
    output = job / "export.jsonl"
    outer = min(limits["job_seconds"], 180)
    internal = min(max(1, outer - 5), MAX_ANALYSIS_SECONDS)
    cpus = _available_cpus()
    command = [
        str(_PRLIMIT), f"--as={MAX_ADDRESS_SPACE}", f"--fsize={MAX_FILE_BYTES}",
        "--core=0", f"--cpu={2 * outer}", "--",
        str(toolchain.ghidra_home / "support/analyzeHeadless"), str(project), "analysis",
        "-import", str(target), "-loader", {"ELF64": "ElfLoader", "PE64": "PeLoader"}[format_name],
        "-scriptPath", str(scripts), "-analysisTimeoutPerFile", str(internal), "-max-cpu", str(cpus),
        "-postScript", script.name, str(output), str(min(MAX_FUNCTIONS, limits["functions"])),
        str(min(len(ranges) * 256, limits["instructions"])), str(export_limit),
        *(f"{offset}:{size}" for offset, size in ranges),
    ]
    if cfg or xrefs:
        mode = "xrefs" if xrefs else "cfg"
        command.append(f'{mode}:{min(limits["blocks"], 20000)}:{min(limits["edges"], 50000)}:'
                       f'{min(limits["instructions"], 100000)}')
    env = {
        "PATH": f"{toolchain.java_home / 'bin'}:{os.defpath}", "JAVA_HOME": str(toolchain.java_home),
        "HOME": str(home), "XDG_CONFIG_HOME": str(home), "XDG_CACHE_HOME": str(home), "TMPDIR": str(temporary),
        "LC_ALL": "C", "GHIDRA_HEADLESS_MAXMEM": f"{HEAP_MIB}m",
        "JDK_JAVA_OPTIONS": (
            f"-Xmx{HEAP_MIB}m -Duser.home={home} -Djava.io.tmpdir={temporary} "
            f"-XX:ActiveProcessorCount={cpus} -XX:CompressedClassSpaceSize=96m "
            "-XX:ReservedCodeCacheSize=96m -XX:MaxDirectMemorySize=128m"
        ),
    }
    log_limit = min(MAX_OUTPUT_BYTES, limits["report_bytes"])
    try:
        logs, exit_status, duration = _headless(command, job, env, log_limit, outer)
        records = _export_bytes(output, export_limit, logs)
    finally:
        if not os.path.samestat(original, _input_identity(target, len(data), digest)):
            raise GhidraError("GHIDRA_COPY_INTEGRITY_MISMATCH")
    return records, {
        "exit_status": exit_status, "duration_ms": duration, "analysis_timeout_seconds": internal,
        "process_timeout_seconds": outer, "cpu_option": cpus, "heap_mib": HEAP_MIB,
        "address_space_bytes": MAX_ADDRESS_SPACE, "file_size_limit": MAX_FILE_BYTES,
        "project_bytes_limit": MAX_PROJECT_BYTES, "export_bytes_limit": export_limit,
        "log_bytes_limit": log_limit,
    }
