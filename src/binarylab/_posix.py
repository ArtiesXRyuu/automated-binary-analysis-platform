"""Internal descriptor-relative filesystem operations for Linux ingestion."""

import errno
import os
import stat
import sys
from contextlib import contextmanager
from pathlib import Path

from .errors import ErrorCode, IngestError

CHUNK_BYTES = 65536


def require_secure_io() -> None:
    methods = {os.open, os.mkdir, os.link, os.unlink, os.rmdir}
    flags = ("O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC", "O_NONBLOCK", "O_NOCTTY", "O_PATH")
    if (
        sys.platform != "linux"
        or not methods <= os.supports_dir_fd
        or os.link not in os.supports_follow_symlinks
        or not all(hasattr(os, flag) for flag in flags)
    ):
        raise IngestError(ErrorCode.UNSUPPORTED_PLATFORM)


def _directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_error(error: OSError) -> IngestError:
    if error.errno in {errno.ELOOP, errno.ENOTDIR}:
        return IngestError(ErrorCode.UNSAFE_PATH)
    return IngestError(ErrorCode.READ_FAILED)


@contextmanager
def directory(parent: int, parts: tuple[str, ...], *, create: bool = False, trusted: bool = True):
    if any(not part or part in {".", ".."} or "/" in part or "\\" in part for part in parts):
        raise IngestError(ErrorCode.UNSAFE_PATH)
    fd = os.dup(parent)
    try:
        for part in parts:
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                except OSError:
                    raise IngestError(ErrorCode.SNAPSHOT_PUBLICATION_FAILED) from None
            try:
                child = os.open(part, _directory_flags(), dir_fd=fd)
            except OSError as error:
                raise _open_error(error) from None
            previous, fd = fd, child
            os.close(previous)
            if trusted:
                info = os.fstat(fd)
                if info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
                    raise IngestError(ErrorCode.UNSAFE_PATH)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def repository(path: Path):
    absolute = path.absolute()
    if absolute.anchor != "/" or len(absolute.parts) < 2:
        raise IngestError(ErrorCode.UNSAFE_PATH)
    fd = os.open("/", _directory_flags())
    try:
        # Deployment controls the absolute ancestors. No component may redirect.
        with (
            directory(fd, absolute.parts[1:-1], trusted=False) as parent,
            directory(parent, (absolute.name,)) as root,
        ):
            yield root
    finally:
        os.close(fd)


@contextmanager
def regular_file(parent: int, parts: tuple[str, ...]):
    if not parts:
        raise IngestError(ErrorCode.UNSAFE_PATH)
    with directory(parent, parts[:-1]) as container:
        name = parts[-1]
        if not name or name in {".", ".."} or "/" in name or "\\" in name:
            raise IngestError(ErrorCode.UNSAFE_PATH)
        try:
            handle = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=container)
        except OSError as error:
            raise _open_error(error) from None
        try:
            selected = os.fstat(handle)
            if stat.S_ISLNK(selected.st_mode):
                raise IngestError(ErrorCode.UNSAFE_PATH)
            if not stat.S_ISREG(selected.st_mode):
                raise IngestError(ErrorCode.NON_REGULAR_FILE)
            # Linux procfs promotes the pinned inode to a readable descriptor.
            # Resolving the original filename again would reintroduce a race.
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
            try:
                fd = os.open(f"/proc/self/fd/{handle}", flags)
            except OSError:
                raise IngestError(ErrorCode.READ_FAILED) from None
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or not os.path.samestat(info, selected):
                    raise IngestError(ErrorCode.UNSAFE_PATH)
                yield fd, info
            finally:
                os.close(fd)
        finally:
            os.close(handle)


def read_chunk(fd: int, size: int) -> bytes:
    try:
        return os.read(fd, size)
    except OSError:
        raise IngestError(ErrorCode.READ_FAILED) from None


def unchanged(fd: int, before: os.stat_result, size: int) -> bool:
    after = os.fstat(fd)
    return (
        before.st_size == after.st_size == size
        and before.st_mtime_ns == after.st_mtime_ns
        and before.st_ctime_ns == after.st_ctime_ns
    )
