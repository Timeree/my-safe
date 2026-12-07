"""FUSE operations backed by an encrypted safe directory."""

from __future__ import annotations

import errno
import itertools
import os
import stat
from dataclasses import dataclass

from mfusepy import FuseOSError, Operations

from .cipher import Cipher, InvalidContent, InvalidName, NameTooLong, OVERHEAD, legal_name


@dataclass
class _State:
    cpath: str
    data: bytearray
    dirty: bool = False
    deleted: bool = False


class SafeFS(Operations):
    use_ns = True

    def __init__(self, root: str, cipher: Cipher):
        self.root = root
        self.cipher = cipher
        self._states: dict[str, _State] = {}
        self._handles: dict[int, _State] = {}
        self._ids = itertools.count(1)

    def _cpath(self, path: str) -> str:
        try:
            parts = [self.cipher.encode_name(part) for part in path.split("/") if part]
        except NameTooLong as exc:
            raise FuseOSError(errno.ENAMETOOLONG) from exc
        except InvalidName as exc:
            raise FuseOSError(errno.EINVAL) from exc
        return os.path.join(self.root, *parts)

    def _stat(self, path: str) -> tuple[str, os.stat_result]:
        cpath = self._cpath(path)
        try:
            st = os.lstat(cpath)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            raise FuseOSError(errno.EIO)
        return cpath, st

    def _load(self, cpath: str) -> bytearray:
        try:
            with open(cpath, "rb") as file:
                blob = file.read()
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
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

    def _save(self, state: _State) -> None:
        if state.deleted:
            return
        blob = self.cipher.encrypt(bytes(state.data))
        try:
            with open(state.cpath, "wb") as file:
                file.write(blob)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        state.dirty = False

    def _drop(self, state: _State) -> None:
        if all(other is not state for other in self._handles.values()):
            if self._states.get(state.cpath) is state:
                del self._states[state.cpath]

    def _resize(self, state: _State, length: int) -> None:
        if length < len(state.data):
            del state.data[length:]
        elif length > len(state.data):
            state.data.extend(b"\0" * (length - len(state.data)))
        state.dirty = True

    def getattr(self, path: str, fh: int | None = None) -> dict:
        state = self._handles.get(fh) if fh is not None else None
        cpath = state.cpath if state is not None else self._cpath(path)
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
            fd = os.open(cpath, os.O_CREAT | os.O_WRONLY | os.O_EXCL, mode)
        except FileExistsError as exc:
            if flags & os.O_EXCL:
                raise FuseOSError(errno.EEXIST) from exc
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
            self._save(state)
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
        end = offset + len(data)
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
        return self.flush(path, fh)

    def release(self, path: str, fh: int) -> int:
        state = self._handles.pop(fh, None)
        if state is None:
            return 0
        if state.dirty:
            self._save(state)
        self._drop(state)
        return 0

    def truncate(self, path: str, length: int, fh: int | None = None) -> int:
        if length < 0:
            raise FuseOSError(errno.EINVAL)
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

    def chmod(self, path: str, mode: int) -> int:
        cpath, _ = self._stat(path)
        try:
            os.chmod(cpath, mode)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        return 0

    def chown(self, path: str, uid: int, gid: int) -> int:
        cpath, _ = self._stat(path)
        try:
            os.chown(cpath, uid, gid)
        except OSError as exc:
            raise FuseOSError(exc.errno) from exc
        return 0

    def utimens(self, path: str, times: tuple[int, int] | None = None) -> int:
        cpath, _ = self._stat(path)
        try:
            if times is None:
                os.utime(cpath)
            else:
                os.utime(cpath, ns=times)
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
        return {key: getattr(st, key) for key in keys}

    def destroy(self, path: str) -> None:
        for state in list(self._states.values()):
            if state.dirty:
                self._save(state)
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
            seen.add(name)
            count += 1
            if is_dir:
                stack.append(entry.path)
    return count
