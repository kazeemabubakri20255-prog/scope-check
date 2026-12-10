"""Command-line interface: scope-check -s SCOPE [TARGET ...]"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable, Sequence

from . import __version__
from .scope import Decision, Scope, ScopeError, Verdict, load, target_from_line

EXIT_ALL_IN = 0
EXIT_SOME_OUT = 1
EXIT_ERROR = 2

_COLORS = {Verdict.IN_SCOPE: "\033[32m", Verdict.OUT_OF_SCOPE: "\033[31m", Verdict.NOT_LISTED: "\033[33m"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scope-check",
        description="Check whether URLs, hosts or IPs are in a bug bounty program's scope.",
        epilog="Targets come from the arguments, or one per line on stdin. "
        "Exit codes: 0 all in scope, 1 any target not in scope, 2 error.",
    )
    p.add_argument(
        "-s", "--scope", required=True, help="scope file: HackerOne scope CSV, or one entry per line"
    )
    p.add_argument("targets", nargs="*", help="URLs, hostnames or IP addresses to check")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--filter", action="store_true", help="print only in-scope targets, one per line")
    out.add_argument("--json", action="store_true", help="print decisions as JSON")
    out.add_argument("--list", action="store_true", help="print how the scope file was understood, then exit")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _targets(args: argparse.Namespace) -> Iterable[str]:
    if args.targets:
        yield from args.targets
        return
    for line in sys.stdin:
        target = target_from_line(line)
        if target:
            yield target


def describe(scope: Scope) -> str:
    lines = []
    for title, rules in (("In scope", scope.included), ("Out of scope", scope.excluded)):
        lines.append(f"{title} ({len(rules)}):")
        for r in rules:
            extra = []
            if r.asset.bounty is not None:
                extra.append("bounty" if r.asset.bounty else "no bounty")
            if r.asset.max_severity:
                extra.append(f"max {r.asset.max_severity}")
            note = f"  ({', '.join(extra)})" if extra else ""
            lines.append(f"  {r.kind:<8} {r.asset.identifier}{note}")
    if scope.unsupported:
        lines.append(f"Not matched by this tool ({len(scope.unsupported)}), check these by hand:")
        for a in scope.unsupported:
            lines.append(f"  {a.asset_type or '?':<8} {a.identifier}")
    return "\n".join(lines)


def _row(d: Decision, color: bool) -> str:
    label = f"{d.verdict.value:<12}"
    if color:
        label = f"{_COLORS[d.verdict]}{label}\033[0m"
    extra = ""
    if d.verdict is Verdict.IN_SCOPE and d.asset is not None:
        bits = []
        if d.asset.bounty is not None:
            bits.append("bounty" if d.asset.bounty else "no bounty")
        if d.asset.max_severity:
            bits.append(f"max {d.asset.max_severity}")
        if bits:
            extra = f" [{', '.join(bits)}]"
    return f"{label} {d.target}  ({d.reason}){extra}"


def _as_json(d: Decision) -> dict:
    asset = d.asset
    return {
        "target": d.target,
        "verdict": d.verdict.value,
        "reason": d.reason,
        "entry": None
        if asset is None
        else {
            "identifier": asset.identifier,
            "asset_type": asset.asset_type or None,
            "bounty": asset.bounty,
            "max_severity": asset.max_severity or None,
            "instruction": asset.instruction or None,
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        scope = load(args.scope)
    except ScopeError as e:
        print(f"scope error: {e}", file=sys.stderr)
        return EXIT_ERROR

    if args.list:
        print(describe(scope))
        return EXIT_ALL_IN

    color = not args.no_color and sys.stdout.isatty()
    decisions: list[Decision] = []
    bad_input = False
    for raw in _targets(args):
        try:
            d = scope.check(raw)
        except ValueError as e:
            print(f"skipped: {e}", file=sys.stderr)
            bad_input = True
            continue
        decisions.append(d)
        if args.filter:
            if d.verdict is Verdict.IN_SCOPE:
                print(d.target, flush=True)
        elif not args.json:
            print(_row(d, color), flush=True)

    if args.json:
        print(json.dumps([_as_json(d) for d in decisions], indent=2))
    if not decisions:
        print("no targets to check", file=sys.stderr)
        return EXIT_ERROR
    if bad_input or any(d.verdict is not Verdict.IN_SCOPE for d in decisions):
        return EXIT_SOME_OUT
    return EXIT_ALL_IN


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
