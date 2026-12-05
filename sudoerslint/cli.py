"""Command line interface for sudoerslint."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .core import SEV_RANK, SEVERITIES, audit_parsed, parse_sudoers, read_file

DEFAULT_PATH = "/etc/sudoers"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sudoerslint",
        description="Offline sudoers risk checker. Reads local files only; "
                    "does not validate syntax and does not replace visudo -c.",
    )
    p.add_argument("paths", nargs="*", default=[DEFAULT_PATH],
                   help=f"sudoers files or directories such as /etc/sudoers.d; '-' reads "
                        f"standard input (default: {DEFAULT_PATH})")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--json", dest="format", action="store_const", const="json",
                   help="shortcut for --format json")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info",
                   help="hide findings below this severity (default: info)")
    p.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                   help="exit 1 if any finding is at or above this severity (default: medium)")
    p.add_argument("--all-files", action="store_true",
                   help="in directories, also scan names containing '.' or ending in '~' "
                        "(sudo's #includedir skips them)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _skipped_by_sudo(name: str) -> bool:
    return name.endswith("~") or "." in name


def collect_files(paths, all_files: bool = False):
    """Expand directories (non-recursive). Returns (files, skipped, errors)."""
    files, skipped, errors = [], [], []
    for path in paths:
        if not os.path.isdir(path):
            files.append(path)
            continue
        try:
            names = sorted(os.listdir(path))
        except OSError as exc:
            errors.append((path, exc.strerror or str(exc)))
            continue
        for name in names:
            full = os.path.join(path, name)
            if not os.path.isfile(full):
                continue
            if not all_files and _skipped_by_sudo(name):
                skipped.append(full)
                continue
            files.append(full)
    return files, skipped, errors


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    min_rank = SEV_RANK[args.min_severity]
    fail_rank = SEV_RANK[args.fail_on]

    files, skipped, errors = collect_files(args.paths, args.all_files)
    for path in skipped:
        print(f"sudoerslint: skipped {path} (sudo ignores it in #includedir; "
              "use --all-files to scan)", file=sys.stderr)

    parsed = {}
    for path in files:
        try:
            text = sys.stdin.read() if path == "-" else read_file(path)
            parsed[path] = parse_sudoers(text)
        except OSError as exc:
            errors.append((path, exc.strerror or str(exc)))
    for path, msg in errors:
        print(f"sudoerslint: cannot read {path}: {msg}", file=sys.stderr)

    # use_pty is normally set once in the main sudoers file; if any scanned
    # file sets it globally, do not report it as missing in the others.
    any_use_pty = any(cfg.use_pty_global for cfg in parsed.values())

    results = {}
    exit_code = 0
    for path, cfg in parsed.items():
        findings = audit_parsed(cfg, assume_use_pty=any_use_pty)
        results[path] = [f for f in findings if SEV_RANK[f.severity] >= min_rank]
        if any(SEV_RANK[f.severity] >= fail_rank for f in findings):
            exit_code = 1
    if errors:
        exit_code = 2

    if args.format == "json":
        print(json.dumps({p: [f.to_dict() for f in fs] for p, fs in results.items()}, indent=2))
    else:
        for path, fs in results.items():
            if not fs:
                print(f"{path}: no findings")
                continue
            for f in fs:
                loc = f"{path}:{f.line}" if f.line else f"{path}:-"
                print(f"{loc}: {f.severity.upper()} {f.rule} {f.message}")
            print(f"{path}: {len(fs)} finding(s)")
    return exit_code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
