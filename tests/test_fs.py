import errno
import os

import pytest

from mysafe.cipher import Cipher
from mysafe.fs import SafeFS, UTIME_NOW, UTIME_OMIT, validate

PASSWORD = "test-password"


@pytest.fixture()
def env(tmp_path):
    safe = tmp_path / "safe"
    safe.mkdir()
    cipher = Cipher(PASSWORD)
    return SafeFS(str(safe), cipher), cipher, safe


def write_file(fs, path, data):
    fh = fs.create(path, 0o644, os.O_CREAT | os.O_WRONLY)
    fs.write(path, data, 0, fh)
    fs.flush(path, fh)
    fs.release(path, fh)


def read_file(fs, path):
    size = fs.getattr(path)["st_size"]
    fh = fs.open(path, os.O_RDONLY)
    try:
        return fs.read(path, size, 0, fh)
    finally:
        fs.release(path, fh)


def test_create_write_read(env):
    fs, _, safe = env
    write_file(fs, "/hello.txt", b"hello world")
    assert fs.getattr("/hello.txt")["st_size"] == 11
    assert read_file(fs, "/hello.txt") == b"hello world"

    stored = list(safe.iterdir())
    assert len(stored) == 1
    assert stored[0].name != "hello.txt"
    assert b"hello world" not in stored[0].read_bytes()


def test_nested_directories(env):
    fs, _, _ = env
    fs.mkdir("/docs", 0o755)
    fs.mkdir("/docs/sub", 0o755)
    write_file(fs, "/docs/sub/a.txt", b"a")
    write_file(fs, "/docs/b.txt", b"b")

    assert fs.readdir("/", 0) == [".", "..", "docs"]
    assert set(fs.readdir("/docs", 0)) == {".", "..", "b.txt", "sub"}
    assert read_file(fs, "/docs/sub/a.txt") == b"a"


def test_truncate_and_extend(env):
    fs, _, _ = env
    write_file(fs, "/f", b"abcdef")
    fh = fs.open("/f", os.O_RDWR)
    fs.truncate("/f", 3, fh)
    fs.flush("/f", fh)
    assert read_file(fs, "/f") == b"abc"

    fs.truncate("/f", 5, fh)
    fs.flush("/f", fh)
    assert read_file(fs, "/f") == b"abc\0\0"
    fs.release("/f", fh)


def test_open_truncate(env):
    fs, _, _ = env
    write_file(fs, "/f", b"abcdef")
    fh = fs.open("/f", os.O_RDWR | os.O_TRUNC)
    assert fs.getattr("/f", fh)["st_size"] == 0
    fs.release("/f", fh)
    assert read_file(fs, "/f") == b""


def test_metadata(env):
    fs, _, _ = env
    write_file(fs, "/f", b"x")
    fs.chmod("/f", 0o600)
    assert fs.getattr("/f")["st_mode"] & 0o777 == 0o600
    fs.utimens("/f", (1_000_000_000, 2_000_000_000))
    st = fs.getattr("/f")
    assert st["st_atime"] == 1_000_000_000
    assert st["st_mtime"] == 2_000_000_000
    fs.utimens("/f")


def test_utimens_sentinels(env):
    fs, _, _ = env
    write_file(fs, "/f", b"x")
    fs.utimens("/f", (1_000_000_000, 2_000_000_000))

    fs.utimens("/f", (UTIME_OMIT, UTIME_NOW))
    st = fs.getattr("/f")
    assert st["st_atime"] == 1_000_000_000
    assert st["st_mtime"] > 2_000_000_000
    mtime = st["st_mtime"]

    fs.utimens("/f", (UTIME_NOW, UTIME_OMIT))
    st = fs.getattr("/f")
    assert st["st_mtime"] == mtime
    assert st["st_atime"] > 1_000_000_000


def test_fsync(env):
    fs, _, _ = env
    write_file(fs, "/f", b"x")
    fh = fs.open("/f", os.O_RDWR)
    fs.write("/f", b"y", 0, fh)
    assert fs.fsync("/f", 0, fh) == 0
    assert fs.fsync("/f", 1, fh) == 0
    fs.release("/f", fh)
    assert read_file(fs, "/f") == b"y"


def test_save_is_atomic_on_failure(env, monkeypatch):
    fs, cipher, safe = env
    write_file(fs, "/f", b"old")
    stored = next(safe.iterdir())
    old = stored.read_bytes()

    fh = fs.open("/f", os.O_RDWR)
    fs.write("/f", b"new", 0, fh)
    original = cipher.encrypt

    def fail(data):
        raise RuntimeError("boom")

    monkeypatch.setattr(cipher, "encrypt", fail)
    with pytest.raises(RuntimeError):
        fs.flush("/f", fh)
    assert stored.read_bytes() == old

    monkeypatch.setattr(cipher, "encrypt", original)
    fs.release("/f", fh)
    assert read_file(fs, "/f") == b"new"


def test_save_leaves_no_temporary_files(env):
    fs, cipher, safe = env
    write_file(fs, "/f", b"x")
    names = [cipher.decode_name(path.name) for path in safe.iterdir()]
    assert not any(name.startswith(".mysafe-tmp-") for name in names)


def test_rejects_symlinked_component(env, tmp_path):
    fs, cipher, safe = env
    fs.mkdir("/d", 0o755)
    encoded = cipher.encode_name("d")
    os.rmdir(safe / encoded)
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, safe / encoded)

    with pytest.raises(OSError) as exc:
        fs.getattr("/d")
    assert exc.value.errno == errno.EIO


def test_rename_open_file(env):
    fs, _, _ = env
    write_file(fs, "/a", b"abc")
    fh = fs.open("/a", os.O_RDWR)
    fs.rename("/a", "/b")
    fs.write("/b", b"Z", 1, fh)
    assert fs.getattr("/b", fh)["st_size"] == 3
    fs.release("/b", fh)

    with pytest.raises(OSError) as exc:
        fs.getattr("/a")
    assert exc.value.errno == errno.ENOENT
    assert read_file(fs, "/b") == b"aZc"


def test_rename_directory_with_open_file(env):
    fs, _, _ = env
    fs.mkdir("/d", 0o755)
    write_file(fs, "/d/f", b"abc")
    fh = fs.open("/d/f", os.O_RDWR)
    fs.rename("/d", "/e")
    fs.write("/e/f", b"X", 0, fh)
    fs.release("/e/f", fh)
    assert read_file(fs, "/e/f") == b"Xbc"


def test_unlink_open_file_discards_writes(env):
    fs, _, safe = env
    write_file(fs, "/f", b"abc")
    fh = fs.open("/f", os.O_RDWR)
    fs.unlink("/f")
    fs.write("/f", b"discard", 0, fh)
    fs.release("/f", fh)

    with pytest.raises(OSError) as exc:
        fs.getattr("/f")
    assert exc.value.errno == errno.ENOENT
    assert validate(str(safe), fs.cipher) == 0


def test_handles_share_state(env):
    fs, _, _ = env
    write_file(fs, "/f", b"abc")
    one = fs.open("/f", os.O_RDWR)
    two = fs.open("/f", os.O_RDWR)
    fs.write("/f", b"X", 0, one)
    assert fs.read("/f", 3, 0, two) == b"Xbc"
    fs.release("/f", one)
    fs.release("/f", two)
    assert read_file(fs, "/f") == b"Xbc"


def test_create_existing(env):
    fs, _, _ = env
    write_file(fs, "/f", b"abc")
    fh = fs.create("/f", 0o644, os.O_CREAT | os.O_WRONLY)
    assert fs.read("/f", 3, 0, fh) == b"abc"
    fs.release("/f", fh)

    with pytest.raises(OSError) as exc:
        fs.create("/f", 0o644, os.O_CREAT | os.O_WRONLY | os.O_EXCL)
    assert exc.value.errno == errno.EEXIST


def test_long_name(env):
    fs, _, _ = env
    with pytest.raises(OSError) as exc:
        fs.create("/" + "x" * 200, 0o644, os.O_CREAT | os.O_WRONLY)
    assert exc.value.errno == errno.ENAMETOOLONG


def test_validate(env):
    fs, cipher, safe = env
    fs.mkdir("/d", 0o755)
    write_file(fs, "/d/a", b"a")
    write_file(fs, "/b", b"b")
    assert validate(str(safe), cipher) == 3


def test_validate_wrong_password(env):
    fs, _, safe = env
    write_file(fs, "/a", b"a")
    with pytest.raises(ValueError, match="cannot decrypt name"):
        validate(str(safe), Cipher("wrong-password"))


def test_validate_rejects_bad_name(env):
    fs, cipher, safe = env
    write_file(fs, "/a", b"a")
    name = next(safe.iterdir()).name
    os.rename(safe / name, safe / "not-base62!")
    with pytest.raises(ValueError):
        validate(str(safe), cipher)


def test_validate_rejects_noncanonical_name(env):
    fs, cipher, safe = env
    write_file(fs, "/a", b"a")
    name = next(safe.iterdir()).name
    os.rename(safe / name, safe / (name + "_"))
    with pytest.raises(ValueError):
        validate(str(safe), cipher)


def test_validate_rejects_symlink(env):
    fs, cipher, safe = env
    write_file(fs, "/a", b"a")
    os.symlink("a", safe / "link")
    with pytest.raises(ValueError, match="unsupported entry type"):
        validate(str(safe), cipher)


def test_validate_rejects_truncated_content(env):
    fs, cipher, safe = env
    write_file(fs, "/a", b"a")
    next(safe.iterdir()).write_bytes(b"x")
    with pytest.raises(ValueError, match="truncated"):
        validate(str(safe), cipher)


def test_truncate_by_fh_without_path(env):
    fs, _, _ = env
    write_file(fs, "/f", b"abcdef")
    fh = fs.open("/f", os.O_RDWR)
    fs.truncate(None, 2, fh)
    assert fs.read("/f", 10, 0, fh) == b"ab"
    fs.release("/f", fh)
    assert read_file(fs, "/f") == b"ab"


@pytest.mark.parametrize(
    "call",
    [
        lambda fs: fs.chmod(None, 0o600),
        lambda fs: fs.chown(None, 0, 0),
        lambda fs: fs.utimens(None),
    ],
)
def test_metadata_without_path(env, call):
    fs, _, _ = env
    with pytest.raises(OSError) as exc:
        call(fs)
    assert exc.value.errno == errno.EIO


def test_write_rejects_oversize(env):
    fs, _, _ = env
    fh = fs.create("/f", 0o644, os.O_CREAT | os.O_WRONLY)
    with pytest.raises(OSError) as exc:
        fs.write("/f", b"x", 1 << 30, fh)
    assert exc.value.errno == errno.EFBIG
    fs.release("/f", fh)
    assert read_file(fs, "/f") == b""


def test_create_on_directory(env):
    fs, _, _ = env
    fs.mkdir("/d", 0o755)
    with pytest.raises(OSError) as exc:
        fs.create("/d", 0o644, os.O_CREAT | os.O_WRONLY)
    assert exc.value.errno == errno.EISDIR


def test_create_failure_leaves_no_file(env, monkeypatch):
    fs, cipher, safe = env

    def fail(data):
        raise RuntimeError("boom")

    monkeypatch.setattr(cipher, "encrypt", fail)
    with pytest.raises(RuntimeError):
        fs.create("/f", 0o644, os.O_CREAT | os.O_WRONLY)
    assert list(safe.iterdir()) == []


def test_statfs_namemax(env):
    fs, _, _ = env
    assert fs.statfs("/")["f_namemax"] <= 255
