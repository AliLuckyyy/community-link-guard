"""Command-line interface: `link-guard <url>...` or scan a whole message."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import DEFAULT_TRUSTED, Verdict, analyze_message, analyze_url

LEVEL_MARK = {"safe": "OK  ", "low": "LOW ", "medium": "MED ", "high": "HIGH"}


def _load_trusted(args: argparse.Namespace) -> tuple[str, ...]:
    trusted = list(DEFAULT_TRUSTED) if not args.no_defaults else []
    trusted.extend(args.trusted or [])
    if args.trusted_file:
        for line in Path(args.trusted_file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                trusted.append(line)
    return tuple(dict.fromkeys(trusted))


def _print_verdict(verdict: Verdict) -> None:
    print(f"[{LEVEL_MARK[verdict.level]}] {verdict.score:>3}/100  {verdict.url}")
    for finding in verdict.findings:
        sign = f"+{finding.points}" if finding.points else " 0"
        print(f"       {sign:>4}  {finding.code}: {finding.detail}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="link-guard",
        description="Score links for phishing signals, offline. Nothing is fetched.",
    )
    parser.add_argument("urls", nargs="*", help="URLs to check (or pipe a message on stdin)")
    parser.add_argument("--message", metavar="TEXT", help="scan every link inside this chat message")
    parser.add_argument("--trusted", action="append", metavar="DOMAIN", help="add a trusted domain (repeatable)")
    parser.add_argument("--trusted-file", metavar="PATH", help="file with one trusted domain per line")
    parser.add_argument("--no-defaults", action="store_true", help="ignore the built-in trusted list")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = parser.parse_args(argv)

    trusted = _load_trusted(args)
    if args.message:
        verdicts = analyze_message(args.message, trusted)
    elif args.urls:
        verdicts = [analyze_url(url, trusted) for url in args.urls]
    elif not sys.stdin.isatty():
        verdicts = analyze_message(sys.stdin.read(), trusted)
    else:
        parser.print_usage(sys.stderr)
        print("link-guard: give at least one URL, --message, or piped text", file=sys.stderr)
        return 64

    if args.json:
        print(json.dumps([v.to_dict() for v in verdicts], indent=2, ensure_ascii=False))
    elif not verdicts:
        print("No links found.")
    else:
        for verdict in verdicts:
            _print_verdict(verdict)

    worst = max((v.score for v in verdicts), default=0)
    if worst >= 60:
        return 2
    if worst >= 35:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
