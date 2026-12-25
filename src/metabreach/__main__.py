"""metabreach command line interface."""
from __future__ import annotations

import argparse

from . import audit_file, passes, render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="metabreach", description="cloud metadata SSRF encoding-bypass detector")
    p.add_argument("--targets", required=True, help="target URL/deny lines")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--fail-on", choices=("none", "critical", "high", "medium", "low", "info"), default="high")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = audit_file(args.targets)
    print(render_json(report) if args.format == "json" else render_text(report))
    if report.errors:
        return 2
    return 0 if passes(report, args.fail_on) else 1


if __name__ == "__main__":
    raise SystemExit(main())
