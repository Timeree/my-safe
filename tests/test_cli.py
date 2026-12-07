import sys
from types import SimpleNamespace

import pytest

from mysafe import cli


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


def test_update_os_error(monkeypatch):
    def fail(command, check):
        raise OSError("pip missing")

    monkeypatch.setattr(cli.subprocess, "run", fail)
    assert cli.main(["update"]) == 1


def test_command_required():
    with pytest.raises(SystemExit):
        cli.main([])
