"""FUSE operations backed by an encrypted safe directory."""

from __future__ import annotations

import errno
import itertools
import os
import secrets
import stat
import time
from dataclasses import dataclass

from mfusepy import FuseOSError, Operations

from .cipher import Cipher, InvalidContent, InvalidName, NameTooLong, OVERHEAD, legal_name

UTIME_NOW = (1 << 30) - 1
UTIME_OMIT = (1 << 30) - 2
_NOW_VALUES = {UTIME_NOW, -1}
_OMIT_VALUES = {UTIME_OMIT, -2}
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_ODIR = getattr(os, "O_DIRECTORY", 0)
_MAX_SIZE = 1 << 30


@dataclass
class _State:
    cpath: str
    data: bytearray
    dirty: bool = False
    deleted: bool = False


class SafeFS(Operations):
    use_ns = True

    def __init__(self, root: str, cipher: Cipher):
        self.root = os.path.realpath(root)
        self.cipher = cipher
        self._states: dict[str, _State] = {}
        self._handles: dict[int, _State] = {}
        self._ids = itertools.count(1)

    def _cpath(self, path: str | None) -> str:
        if path is None:
            raise FuseOSError(errno.EIO)
        try:
            parts = [self.cipher.encode_name(part) for part in path.split("/") if part]
        except NameTooLong as exc:
            raise FuseOSError(errno.ENAMETOOLONG) from exc
        except InvalidName as exc:
            raise FuseOSError(errno.EINVAL) from exc
        cpath = os.path.join(self.root, *parts)
        if os.path.realpath(cpath) != cpath:
            raise FuseOSError(errno.EIO)
        return cpath

    def _stat(self, path: str) -> tuple[str, os.stat_result]:
        cpath = self._cpath(path)
        try:
            st = os.lstat(cpath)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            raise FuseOSError(errno.EIO)
        return cpath, st

    def _open_regular(self, cpath: str, flags: int, mode: int = 0o600) -> int:
        if os.path.realpath(cpath) != cpath:
            raise FuseOSError(errno.EIO)
        try:
            fd = os.open(cpath, flags | _NOFOLLOW | _NONBLOCK, mode)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        try:
            regular = stat.S_ISREG(os.fstat(fd).st_mode)
        except OSError as exc:
            os.close(fd)
            raise FuseOSError(exc.errno) from exc
        if not regular:
            os.close(fd)
            raise FuseOSError(errno.EIO)
        return fd

    def _load(self, cpath: str) -> bytearray:
        fd = self._open_regular(cpath, os.O_RDONLY)
        with os.fdopen(fd, "rb") as file:
            blob = file.read()
        try:
            return bytearray(self.cipher.decrypt(blob))
        except InvalidContent as exc:
            raise FuseOSError(errno.EIO) from exc

    def _state(self, cpath: str) -> _State:
        state = self._states.get(cpath)
        if state is None:
            state = _State(cpath, self._load(cpath))
            self._states[cpath] = state
        return state

    def _save(self, state: _State, sync: bool = False) -> None:
        if state.deleted:
            return
        cpath = state.cpath
        if os.path.realpath(cpath) != cpath:
            raise FuseOSError(errno.EIO)
        try:
            st = os.lstat(cpath)
        except FileNotFoundError:
            mode = 0o600
            owner = None
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        else:
            if not stat.S_ISREG(st.st_mode):
                raise FuseOSError(errno.EIO)
            mode = stat.S_IMODE(st.st_mode)
            owner = (st.st_uid, st.st_gid)

        blob = self.cipher.encrypt(bytes(state.data))
        temporary = None
        for _ in range(3):
            name = f".mysafe-tmp-{secrets.token_hex(8)}"
            temporary = os.path.join(os.path.dirname(cpath), self.cipher.encode_name(name))
            try:
                fd = os.open(
                    temporary,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | _NOFOLLOW | _NONBLOCK,
                    mode,
                )
                break
            except FileExistsError:
                continue
            except OSError as exc:
                raise FuseOSError(exc.errno) from exc
        else:
            raise FuseOSError(errno.EEXIST)

        try:
            with os.fdopen(fd, "wb") as file:
                file.write(blob)
                file.flush()
                if sync:
                    os.fsync(file.fileno())
            if owner is not None:
                try:
                    os.chown(temporary, *owner)
                except OSError:
                    pass
            os.chmod(temporary, mode)
            os.replace(temporary, cpath)
            if sync:
                self._sync_dir(os.path.dirname(cpath))
        except OSError as exc:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise FuseOSError(exc.errno) from exc
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        state.dirty = False

    @staticmethod
    def _sync_dir(directory: str) -> None:
        try:
            fd = os.open(directory or ".", os.O_RDONLY | _ODIR)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass

    def _drop(self, state: _State) -> None:
        if all(other is not state for other in self._handles.values()):
            if self._states.get(state.cpath) is state:
                del self._states[state.cpath]

    def _resize(self, state: _State, length: int) -> None:
        if length > _MAX_SIZE:
            raise FuseOSError(errno.EFBIG)
        if length < len(state.data):
            del state.data[length:]
        elif length > len(state.data):
            state.data.extend(b"\0" * (length - len(state.data)))
        state.dirty = True

    def getattr(self, path: str, fh: int | None = None) -> dict:
        state = self._handles.get(fh) if fh is not None else None
        cpath = state.cpath if state is not None else self._cpath(path)
        if os.path.realpath(cpath) != cpath:
            raise FuseOSError(errno.EIO)
        try:
            st = os.lstat(cpath)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        if stat.S_ISDIR(st.st_mode):
            size = st.st_size
        elif stat.S_ISREG(st.st_mode):
            if state is None:
                state = self._states.get(cpath)
            size = len(state.data) if state is not None else max(0, st.st_size - OVERHEAD)
        else:
            raise FuseOSError(errno.EIO)
        return {
            "st_mode": st.st_mode,
            "st_nlink": st.st_nlink,
            "st_size": size,
            "st_uid": st.st_uid,
            "st_gid": st.st_gid,
            "st_ino": st.st_ino,
            "st_dev": st.st_dev,
            "st_atime": st.st_atime_ns,
            "st_mtime": st.st_mtime_ns,
            "st_ctime": st.st_ctime_ns,
            "st_blksize": st.st_blksize,
            "st_blocks": (size + 511) // 512,
        }

    def readdir(self, path: str, fh: int) -> list[str]:
        cpath, _ = self._stat(path)
        names = []
        try:
            entries = list(os.scandir(cpath))
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        for entry in entries:
            try:
                if not (entry.is_dir(follow_symlinks=False) or entry.is_file(follow_symlinks=False)):
                    raise FuseOSError(errno.EIO)
                name = self.cipher.decode_name(entry.name)
                if self.cipher.encode_name(name) != entry.name:
                    raise FuseOSError(errno.EIO)
            except InvalidName as exc:
                raise FuseOSError(errno.EIO) from exc
            except OSError as exc:
                raise FuseOSError(exc.errno) from exc
            names.append(name)
        return [".", "..", *names]

    def open(self, path: str, flags: int) -> int:
        cpath, st = self._stat(path)
        if not stat.S_ISREG(st.st_mode):
            raise FuseOSError(errno.EISDIR)
        state = self._state(cpath)
        if flags & os.O_TRUNC and flags & (os.O_WRONLY | os.O_RDWR):
            self._resize(state, 0)
            self._save(state)
        fh = next(self._ids)
        self._handles[fh] = state
        return fh

    def create(self, path: str, mode: int, flags: int) -> int:
        cpath = self._cpath(path)
        try:
            fd = os.open(cpath, os.O_CREAT | os.O_WRONLY | os.O_EXCL | _NOFOLLOW, mode)
        except FileExistsError as exc:
            if flags & os.O_EXCL:
                raise FuseOSError(errno.EEXIST) from exc
            try:
                existing = os.lstat(cpath)
            except OSError as err:
                raise FuseOSError(err.errno) from err
            if stat.S_ISDIR(existing.st_mode):
                raise FuseOSError(errno.EISDIR) from exc
            state = self._state(cpath)
            if flags & os.O_TRUNC:
                self._resize(state, 0)
                self._save(state)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        else:
            os.close(fd)
            old = self._states.get(cpath)
            if old is not None:
                old.deleted = True
            state = _State(cpath, bytearray(), dirty=True)
            self._states[cpath] = state
            try:
                self._save(state)
            except BaseException:
                self._states.pop(cpath, None)
                try:
                    os.unlink(cpath)
                except OSError:
                    pass
                raise
        fh = next(self._ids)
        self._handles[fh] = state
        return fh

    def read(self, path: str, size: int, offset: int, fh: int) -> bytes:
        state = self._handles.get(fh)
        if state is None:
            raise FuseOSError(errno.EBADF)
        return bytes(state.data[offset : offset + size])

    def write(self, path: str, data: bytes, offset: int, fh: int) -> int:
        state = self._handles.get(fh)
        if state is None:
            raise FuseOSError(errno.EBADF)
        if not data:
            return 0
        if offset < 0:
            raise FuseOSError(errno.EINVAL)
        end = offset + len(data)
        if end > _MAX_SIZE:
            raise FuseOSError(errno.EFBIG)
        if offset > len(state.data):
            state.data.extend(b"\0" * (offset - len(state.data)))
        if end > len(state.data):
            state.data.extend(b"\0" * (end - len(state.data)))
        state.data[offset:end] = data
        state.dirty = True
        return len(data)

    def flush(self, path: str, fh: int) -> int:
        state = self._handles.get(fh)
        if state is not None and state.dirty:
            self._save(state)
        return 0

    def fsync(self, path: str, datasync: int, fh: int) -> int:
        state = self._handles.get(fh)
        if state is None or state.deleted:
            return 0
        if state.dirty:
            self._save(state, sync=True)
            return 0
        try:
            fd = self._open_regular(state.cpath, os.O_RDONLY)
            try:
                if datasync and hasattr(os, "fdatasync"):
                    os.fdatasync(fd)
                else:
                    os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        return 0

    def release(self, path: str, fh: int) -> int:
        state = self._handles.pop(fh, None)
        if state is None:
            return 0
        if state.dirty:
            self._save(state)
        self._drop(state)
        return 0

    def truncate(self, path: str | None, length: int, fh: int | None = None) -> int:
        if length < 0:
            raise FuseOSError(errno.EINVAL)
        if path is None:
            state = self._handles.get(fh) if fh is not None else None
            if state is None:
                raise FuseOSError(errno.EBADF)
            self._resize(state, length)
            return 0
        cpath, st = self._stat(path)
        if not stat.S_ISREG(st.st_mode):
            raise FuseOSError(errno.EISDIR)
        state = self._handles.get(fh) if fh is not None else None
        if state is None:
            state = self._states.get(cpath) or self._state(cpath)
        self._resize(state, length)
        if fh is None:
            self._save(state)
        return 0

    def unlink(self, path: str) -> int:
        cpath, st = self._stat(path)
        if stat.S_ISDIR(st.st_mode):
            raise FuseOSError(errno.EISDIR)
        try:
            os.unlink(cpath)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        state = self._states.pop(cpath, None)
        if state is not None:
            state.deleted = True
        return 0

    def mkdir(self, path: str, mode: int) -> int:
        try:
            os.mkdir(self._cpath(path), mode)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        return 0

    def rmdir(self, path: str) -> int:
        try:
            os.rmdir(self._cpath(path))
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        return 0

    def rename(self, old: str, new: str) -> int:
        old_cpath = self._cpath(old)
        new_cpath = self._cpath(new)
        if old_cpath == new_cpath:
            return 0
        try:
            os.rename(old_cpath, new_cpath)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc

        for cpath, state in list(self._states.items()):
            if cpath == new_cpath or cpath.startswith(new_cpath + os.sep):
                state.deleted = True
                del self._states[cpath]

        moves = []
        for cpath, state in self._states.items():
            if cpath == old_cpath or cpath.startswith(old_cpath + os.sep):
                moves.append((state, new_cpath + cpath[len(old_cpath) :]))
        for state, npath in moves:
            if self._states.get(state.cpath) is state:
                del self._states[state.cpath]
            state.cpath = npath
            self._states[npath] = state
        return 0

    def chmod(self, path: str | None, mode: int) -> int:
        cpath, _ = self._stat(path)
        try:
            os.chmod(cpath, mode)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        return 0

    def chown(self, path: str | None, uid: int, gid: int) -> int:
        cpath, _ = self._stat(path)
        try:
            os.chown(cpath, uid, gid)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        return 0

    def utimens(self, path: str | None, times: tuple[int, int] | None = None) -> int:
        cpath, _ = self._stat(path)
        try:
            if times is None:
                os.utime(cpath)
            else:
                atime, mtime = times
                if atime in _NOW_VALUES or atime in _OMIT_VALUES or mtime in _NOW_VALUES or mtime in _OMIT_VALUES:
                    st = os.stat(cpath)
                    now = time.time_ns()
                    if atime in _NOW_VALUES:
                        atime = now
                    elif atime in _OMIT_VALUES:
                        atime = st.st_atime_ns
                    if mtime in _NOW_VALUES:
                        mtime = now
                    elif mtime in _OMIT_VALUES:
                        mtime = st.st_mtime_ns
                os.utime(cpath, ns=(atime, mtime))
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        return 0

    def statfs(self, path: str) -> dict[str, int]:
        try:
            st = os.statvfs(self.root)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        keys = (
            "f_bsize",
            "f_frsize",
            "f_blocks",
            "f_bfree",
            "f_bavail",
            "f_files",
            "f_ffree",
            "f_favail",
            "f_namemax",
        )
        result = {key: getattr(st, key) for key in keys}
        result["f_namemax"] = min(result["f_namemax"], 255)
        return result

    def destroy(self, path: str) -> None:
        for state in list(self._states.values()):
            if state.dirty:
                self._save(state, sync=True)
        self._handles.clear()
        self._states.clear()


def validate(root: str, cipher: Cipher) -> int:
    """Recursively verify every stored name; return the entry count."""
    if not os.path.isdir(root):
        raise ValueError(f"safe is not a directory: {root}")
    count = 0
    stack = [root]
    while stack:
        cdir = stack.pop()
        try:
            entries = list(os.scandir(cdir))
        except OSError as exc:
            raise ValueError(f"cannot read {cdir}: {exc}") from exc
        seen: set[str] = set()
        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise ValueError(f"cannot stat {entry.path}: {exc}") from exc
            is_dir = stat.S_ISDIR(st.st_mode)
            if not (is_dir or stat.S_ISREG(st.st_mode)):
                raise ValueError(f"unsupported entry type: {entry.path}")
            try:
                name = cipher.decode_name(entry.name)
                if cipher.encode_name(name) != entry.name:
                    raise InvalidName("non-canonical encoded name")
            except InvalidName as exc:
                raise ValueError(
                    f"cannot decrypt name {entry.name!r} in {cdir}: {exc} "
                    "(wrong password or corrupted safe?)"
                ) from exc
            if not legal_name(name):
                raise ValueError(f"illegal decrypted name {name!r} in {cdir}")
            if name in seen:
                raise ValueError(f"duplicate decrypted name {name!r} in {cdir}")
            if not is_dir and st.st_size < OVERHEAD:
                raise ValueError(f"truncated file: {entry.path}")
            seen.add(name)
            count += 1
            if is_dir:
                stack.append(entry.path)
    return count
