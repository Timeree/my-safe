"""Command line entry point for mys."""

from __future__ import annotations

import argparse
import os
import sys


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mys",
        description="Mount an encrypted safe directory through FUSE.",
    )
    parser.add_argument("safe", help="safe directory (created when missing)")
    parser.add_argument(
        "-m",
        "--mount",
        help="mount point (default: ${safe}_mount)",
    )
    parser.add_argument(
        "-p",
        "--password",
        default="default",
        help="vault password (default: default)",
    )
    return parser


def _inside(parent: str, child: str) -> bool:
    try:
        return os.path.commonpath([parent, child]) == parent
    except ValueError:
        return False


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    base = args.safe.rstrip("/\\") or args.safe
    safe = os.path.realpath(os.path.expanduser(args.safe))
    mount = os.path.realpath(os.path.expanduser(args.mount or base + "_mount"))

    if os.path.exists(safe) and not os.path.isdir(safe):
        print(f"mys: safe is not a directory: {safe}", file=sys.stderr)
        return 2
    try:
        os.makedirs(safe, exist_ok=True)
        os.makedirs(mount, exist_ok=True)
    except OSError as exc:
        print(f"mys: cannot prepare directories: {exc}", file=sys.stderr)
        return 2

    if _inside(safe, mount) or _inside(mount, safe):
        print("mys: safe and mount must not overlap", file=sys.stderr)
        return 2
    try:
        if os.listdir(mount):
            print(f"mys: mount point is not empty: {mount}", file=sys.stderr)
            return 2
    except OSError as exc:
        print(f"mys: cannot inspect mount point: {exc}", file=sys.stderr)
        return 2

    from .cipher import Cipher

    cipher = Cipher(args.password)

    try:
        from mfusepy import FUSE

        from .fs import SafeFS, validate
    except Exception as exc:
        print(f"mys: cannot load FUSE filesystem: {exc}", file=sys.stderr)
        print("mys: install fuse3 (libfuse3) or fuse (libfuse2)", file=sys.stderr)
        return 1

    try:
        count = validate(safe, cipher)
    except ValueError as exc:
        print(f"mys: {exc}", file=sys.stderr)
        return 1

    print(f"mys: safe={safe} entries={count}", flush=True)
    print(f"mys: mount={mount} (Ctrl+C or fusermount -u to stop)", flush=True)
    try:
        FUSE(
            SafeFS(safe, cipher),
            mount,
            foreground=True,
            nothreads=True,
            fsname="mys",
            default_permissions=True,
        )
    except KeyboardInterrupt:
        return 0
    except (OSError, RuntimeError) as exc:
        print(f"mys: mount failed: {exc}", file=sys.stderr)
        print("mys: check /dev/fuse and the mount point", file=sys.stderr)
        return 1
    return 0
