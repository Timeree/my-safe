import errno
import os

import pytest

from mysafe.cipher import Cipher
from mysafe.fs import SafeFS, validate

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
