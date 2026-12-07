"""Command line entry point for mysafe."""

from __future__ import annotations

import argparse
import functools
import os
import subprocess
import sys

from . import REPOSITORY, __version__

GIT_URL = f"git+{REPOSITORY}.git@main"
_HEAD = "1;36"
_ITEM = "1;32"


class _ColorHelpFormatter(argparse.HelpFormatter):
    def __init__(self, *args, color: bool = False, **kwargs):
        self.color = color
        super().__init__(*args, **kwargs)

    def _color(self, code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.color else text

    def _format_usage(self, usage, actions, groups, prefix):
        text = super()._format_usage(usage, actions, groups, prefix)
        if self.color:
            raw = prefix or "usage: "
            text = text.replace(raw, self._color(_HEAD, raw), 1)
        return text

    def _format_action(self, action):
        block = super()._format_action(action)
        if self.color:
            invocation = self._format_action_invocation(action)
            if invocation:
                block = block.replace(invocation, self._color(_ITEM, invocation), 1)
        return block


def _color_titles(parser: argparse.ArgumentParser, color: bool) -> None:
    if not color:
        return
    for group in (parser._positionals, parser._optionals):
        if group.title:
            group.title = f"\x1b[{_HEAD}m{group.title}\x1b[0m"


def _color_enabled() -> bool:
    if "NO_COLOR" in os.environ:
        return False
    if os.environ.get("FORCE_COLOR") not in (None, "", "0"):
        return True
    return sys.stdout.isatty()


def _parser(color: bool | None = None) -> argparse.ArgumentParser:
    if color is None:
        color = _color_enabled()
    formatter = functools.partial(_ColorHelpFormatter, color=color)
    parser = argparse.ArgumentParser(
        prog="mysafe",
        description="A minimal FUSE encrypted vault.",
        formatter_class=formatter,
    )
    _color_titles(parser, color)
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    open_cmd = commands.add_parser(
        "open",
        help="mount a safe directory",
        formatter_class=formatter,
    )
    _color_titles(open_cmd, color)
    open_cmd.add_argument("safe", help="safe directory (created when missing)")
    open_cmd.add_argument(
        "-m",
        "--mount",
        help="mount point (default: ${safe}_mount)",
    )
    open_cmd.add_argument(
        "-p",
        "--password",
        default="default",
        help="vault password (default: default)",
    )

    update_cmd = commands.add_parser(
        "update",
        help="update mysafe from GitHub",
        formatter_class=formatter,
    )
    _color_titles(update_cmd, color)
    return parser


def _inside(parent: str, child: str) -> bool:
    try:
        return os.path.commonpath([parent, child]) == parent
    except ValueError:
        return False


def _open(args: argparse.Namespace) -> int:
    base = args.safe.rstrip("/\\") or args.safe
    safe = os.path.realpath(os.path.expanduser(args.safe))
    mount = os.path.realpath(os.path.expanduser(args.mount or base + "_mount"))

    if os.path.exists(safe) and not os.path.isdir(safe):
        print(f"mysafe: safe is not a directory: {safe}", file=sys.stderr)
        return 2
    try:
        os.makedirs(safe, exist_ok=True)
        os.makedirs(mount, exist_ok=True)
    except OSError as exc:
        print(f"mysafe: cannot prepare directories: {exc}", file=sys.stderr)
        return 2

    if _inside(safe, mount) or _inside(mount, safe):
        print("mysafe: safe and mount must not overlap", file=sys.stderr)
        return 2
    try:
        if os.listdir(mount):
            print(f"mysafe: mount point is not empty: {mount}", file=sys.stderr)
            return 2
    except OSError as exc:
        print(f"mysafe: cannot inspect mount point: {exc}", file=sys.stderr)
        return 2

    from .cipher import Cipher

    cipher = Cipher(args.password)

    try:
        from mfusepy import FUSE

        from .fs import SafeFS, validate
    except Exception as exc:
        print(f"mysafe: cannot load FUSE filesystem: {exc}", file=sys.stderr)
        print("mysafe: install fuse3 (libfuse3) or fuse (libfuse2)", file=sys.stderr)
        return 1

    try:
        count = validate(safe, cipher)
    except ValueError as exc:
        print(f"mysafe: {exc}", file=sys.stderr)
        return 1

    print(f"mysafe: safe={safe} entries={count}", flush=True)
    print(f"mysafe: mount={mount} (Ctrl+C or fusermount -u to stop)", flush=True)
    try:
        FUSE(
            SafeFS(safe, cipher),
            mount,
            foreground=True,
            nothreads=True,
            fsname="mysafe",
            default_permissions=True,
        )
    except KeyboardInterrupt:
        return 0
    except (OSError, RuntimeError) as exc:
        print(f"mysafe: mount failed: {exc}", file=sys.stderr)
        print("mysafe: check /dev/fuse and the mount point", file=sys.stderr)
        return 1
    return 0


def _update() -> int:
    command = [
        sys.executable,
        "-m",
        "pip",
        "install",
        "--upgrade",
        "--force-reinstall",
        "--no-deps",
        "--no-cache-dir",
        GIT_URL,
    ]
    print(f"mysafe: updating from {REPOSITORY}", flush=True)
    try:
        code = subprocess.run(command, check=False).returncode
    except OSError as exc:
        print(f"mysafe: update failed: {exc}", file=sys.stderr)
        return 1
    if code:
        print(f"mysafe: update failed with exit code {code}", file=sys.stderr)
        return code
    print("mysafe: update complete")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "update":
        return _update()
    return _open(args)
