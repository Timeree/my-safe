import os
import re
import sys
from types import SimpleNamespace

import pytest

from mysafe import cli


def test_help_color():
    colored = cli._parser(color=True).format_help()
    plain = cli._parser(color=False).format_help()
    assert "\x1b[" in colored
    assert re.sub(r"\x1b\[[0-9;]*m", "", colored) == plain


def test_help_no_color():
    assert "\x1b[" not in cli._parser(color=False).format_help()


def test_color_env(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert cli._color_enabled() is False
    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert cli._color_enabled() is True


def test_parse_mounts():
    text = (
        "mysafe /home/u/vault\\040mount fuse rw 0 0\n"
        "mys /legacy fuse rw 0 0\n"
        "other /tmp/other fuse rw 0 0\n"
        "mysafe /new fuse.mysafe rw 0 0\n"
        "mysafe /blk fuseblk rw 0 0\n"
    )
    assert cli._parse_mounts(text) == ["/home/u/vault mount", "/legacy", "/new"]


def test_list(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_active_mounts", lambda: ["/mnt/one", "/mnt/two"])
    monkeypatch.setattr(cli, "_color_enabled", lambda: False)
    assert cli.main(["ls"]) == 0
    assert capsys.readouterr().out == "MOUNT\n/mnt/one\n/mnt/two\n"


def test_list_alias(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_active_mounts", lambda: [])
    assert cli.main(["list"]) == 0
    assert capsys.readouterr().out == "mysafe: no active mounts\n"


def test_close_not_mounted(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_active_mounts", lambda: [])
    assert cli.main(["close", "/nope"]) == 1
    assert "not a mysafe mount" in capsys.readouterr().err


def test_close_success(monkeypatch, tmp_path, capsys):
    mount = os.path.realpath(str(tmp_path))
    calls = []
    monkeypatch.setattr(cli, "_active_mounts", lambda: [mount])
    monkeypatch.setattr(cli.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda command, check: calls.append(command) or SimpleNamespace(returncode=0),
    )

    assert cli.main(["close", mount]) == 0
    assert calls[0] == ["fusermount3", "-u", mount]
    assert f"unmounted {mount}" in capsys.readouterr().out
    assert not tmp_path.exists()


def test_close_busy(monkeypatch, tmp_path, capsys):
    mount = os.path.realpath(str(tmp_path))
    monkeypatch.setattr(cli, "_active_mounts", lambda: [mount])
    monkeypatch.setattr(cli.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda command, check: SimpleNamespace(returncode=1),
    )

    assert cli.main(["close", mount]) == 1
    assert "cannot unmount" in capsys.readouterr().err
    assert tmp_path.exists()


def test_prepare_creates_and_removes_mount(tmp_path):
    safe = tmp_path / "safe"
    mount = tmp_path / "mount"
    cli._prepare(str(safe), str(mount))
    assert mount.is_dir()
    cli._remove_mountpoint(str(mount))
    assert not mount.exists()
    assert safe.is_dir()


def test_prepare_reuses_empty_mount(tmp_path):
    safe = tmp_path / "safe"
    mount = tmp_path / "mount"
    mount.mkdir()
    cli._prepare(str(safe), str(mount))
    assert mount.is_dir()


def test_prepare_rejects_nonempty_mount(tmp_path):
    safe = tmp_path / "safe"
    mount = tmp_path / "mount"
    mount.mkdir()
    (mount / "keep").write_text("x")
    with pytest.raises(ValueError, match="not empty"):
        cli._prepare(str(safe), str(mount))
    assert (mount / "keep").exists()


def test_prepare_rejects_other_filesystem(monkeypatch, tmp_path):
    safe = tmp_path / "safe"
    mount = tmp_path / "mount"
    mount.mkdir()
    monkeypatch.setattr(cli, "_active_mounts", lambda: [])
    monkeypatch.setattr(cli.os.path, "ismount", lambda path: True)
    with pytest.raises(ValueError, match="another filesystem"):
        cli._prepare(str(safe), str(mount))


def test_prepare_replaces_mysafe_mount(monkeypatch, tmp_path):
    safe = tmp_path / "safe"
    mount = tmp_path / "mount"
    mount.mkdir()
    monkeypatch.setattr(cli, "_active_mounts", lambda: [str(mount)])
    monkeypatch.setattr(cli, "_unmount", lambda path: 0)
    cli._prepare(str(safe), str(mount))
    assert mount.is_dir()


def test_remove_mountpoint_respects_owner(tmp_path):
    mount = tmp_path / "mount"
    mount.mkdir()
    cli._remove_mountpoint(str(mount), (0, 0))
    assert mount.exists()


def test_open_cleans_mount_on_validation_failure(tmp_path, capsys):
    safe = tmp_path / "safe"
    safe.mkdir()
    (safe / "bad!").write_text("x")
    mount = tmp_path / "mount"

    assert cli.main(["open", str(safe), "-m", str(mount)]) == 1
    assert safe.is_dir()
    assert not mount.exists()
    assert "cannot decrypt name" in capsys.readouterr().err


def test_open_rejects_nonempty_mount(tmp_path, capsys):
    safe = tmp_path / "safe"
    safe.mkdir()
    mount = tmp_path / "mount"
    mount.mkdir()
    (mount / "keep").write_text("x")

    assert cli.main(["open", str(safe), "-m", str(mount)]) == 2
    assert (mount / "keep").exists()
    assert "not empty" in capsys.readouterr().err


def test_open_dispatch(monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "_open", lambda args: seen.append(args) or 0)

    assert cli.main(["open", "vault", "-m", "mnt", "-p", "pw"]) == 0
    assert seen[0].safe == "vault"
    assert seen[0].mount == "mnt"
    assert seen[0].password == "pw"


def test_update_success(monkeypatch):
    calls = []

    def fake_run(command, check):
        calls.append((command, check))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    assert cli.main(["update"]) == 0

    command, check = calls[0]
    assert command[:4] == [sys.executable, "-m", "pip", "install"]
    assert "--upgrade" in command
    assert "--force-reinstall" in command
    assert "--no-deps" in command
    assert cli.GIT_URL in command
    assert check is False


def test_update_exit_code(monkeypatch):
    monkeypatch.setattr(cli.subprocess, "run", lambda command, check: SimpleNamespace(returncode=7))
    assert cli.main(["update"]) == 7


def test_update_break_system_packages(monkeypatch):
    calls = []
    monkeypatch.setattr(cli, "_externally_managed", lambda: False)
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda command, check: calls.append(command) or SimpleNamespace(returncode=0),
    )
    assert cli.main(["update", "--break-system-packages"]) == 0
    assert "--break-system-packages" in calls[0]


def test_update_auto_break_system_packages(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(cli, "_externally_managed", lambda: True)
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda command, check: calls.append(command) or SimpleNamespace(returncode=0),
    )
    assert cli.main(["update"]) == 0
    assert "--break-system-packages" in calls[0]
    assert "externally managed" in capsys.readouterr().err


def test_update_os_error(monkeypatch):
    def fail(command, check):
        raise OSError("pip missing")

    monkeypatch.setattr(cli.subprocess, "run", fail)
    assert cli.main(["update"]) == 1


def test_command_required():
    with pytest.raises(SystemExit):
        cli.main([])
