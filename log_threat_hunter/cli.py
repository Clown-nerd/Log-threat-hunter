from __future__ import annotations

import argparse
import sys

from .core import detect, format_json, format_table, load_rules, parse_file


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect threats in Linux auth and web access logs")
    parser.add_argument("--auth", action="append", default=[], metavar="FILE", help="Linux auth.log (repeatable)")
    parser.add_argument("--web", action="append", default=[], metavar="FILE", help="Nginx or Apache access log (repeatable)")
    parser.add_argument("--rules", default="rules", help="Directory of YAML rules (default: rules)")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    parser.add_argument("--year", type=int, help="Year for classic syslog timestamps without a year")
    args = parser.parse_args(argv)
    if not args.auth and not args.web:
        parser.error("provide at least one --auth or --web file")
    try:
        events = [e for path in args.auth for e in parse_file(path, "auth", year=args.year)]
        events += [e for path in args.web for e in parse_file(path, "web", year=args.year)]
        alerts = detect(events, load_rules(args.rules))
    except (OSError, ValueError) as exc:
        print(f"log-threat-hunter: {exc}", file=sys.stderr)
        return 2
    print(format_json(alerts) if args.format == "json" else format_table(alerts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
