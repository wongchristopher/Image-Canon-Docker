"""Descriptor-relative access for private data directories on POSIX."""

from __future__ import annotations

import fcntl
import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def directory(path: Path, create=False, *, root=None):
    path = Path(path)
    if root is None:
        path = path.absolute()
        fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY)
        parts = path.parts[1:]
    else:
        if path.is_absolute():
            raise OSError("Absolute path below data directory")
        fd = os.dup(root)
        parts = path.parts
    try:
        for part in parts:
            if part == "..":
                raise OSError("Parent traversal in data path")
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(
                part, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=fd
            )
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def regular_file(fd, name, flags=os.O_RDONLY, *, private=False):
    if name in ("", ".", "..") or "/" in name:
        raise OSError("Invalid data filename")
    handle = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=fd)
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OSError("Data file must be a regular file with one link")
        if private and (info.st_mode & 0o077 or info.st_uid != os.geteuid()):
            raise PermissionError(
                "Private file must be owned by the current user with mode 0600"
            )
        return handle
    except BaseException:
        os.close(handle)
        raise


def read_file(fd, name, *, private=False, limit=1024 * 1024):
    with os.fdopen(regular_file(fd, name, private=private), "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Data file exceeds size limit")
    return data


def atomic_write(fd, name, data):
    temporary = "." + name + "." + secrets.token_hex(12) + ".tmp"
    handle = regular_file(
        fd, temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, private=True
    )
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        try:
            os.unlink(temporary, dir_fd=fd)
        except FileNotFoundError:
            pass


@contextmanager
def file_lock(fd, name, *, blocking=False):
    handle = regular_file(fd, name, os.O_RDWR | os.O_CREAT, private=True)
    try:
        flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
        fcntl.flock(handle, flags)
        yield
    finally:
        os.close(handle)
