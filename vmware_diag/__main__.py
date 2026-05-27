#!/usr/bin/env python3
"""
vmware_diag/__main__.py
───────────────────────
CLI entry point.

Usage examples
--------------
# Basic scan
python -m vmware_diag vmkernel.log hostd.log

# Only show ERRORs, output Markdown
python -m vmware_diag vmkernel.log --severity ERROR --format markdown

# Filter by time range
python -m vmware_diag vmkernel.log --start "2024-03-15T08:01:00" --end "2024-03-15T08:05:00"

# Isolate HA log entries only
python -m vmware_diag vmkernel.log fdm.log --log-type fdm

# Isolate storage observation events
python -m vmware_diag vmkernel.log vobd.log --log-type vobd

# Search for a keyword and save JSON report
python -m vmware_diag vmkernel.log --search APD --format json --output report.json

# One-line-per-rule triage summary
python -m vmware_diag vmkernel.log hostd.log --summary

# Full findings list
python -m vmware_diag vmkernel.log hostd.log --findings-only
"""

import argparse
import sys
from datetime import datetime
from pathlib import Path

from .parser      import LogParser
from .filters     import LogFilter
from .diagnostics import DiagnosticEngine
from .reporter    import Reporter


def _parse_dt(s: str) -> datetime:
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    raise argparse.ArgumentTypeError(
        f"Cannot parse datetime '{s}'. Use ISO format, e.g. 2024-03-15T08:00:00"
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m vmware_diag",
        description="VMware ESXi log diagnostic tool — parse, filter, and analyse ESXi logs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "logs",
        nargs="+",
        metavar="LOG_FILE",
        help="One or more vmkernel, hostd, or syslog files to analyse.",
    )
    p.add_argument(
        "--severity", "-s",
        default="WARNING",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        metavar="LEVEL",
        help="Minimum severity to include. Default: WARNING",
    )
    p.add_argument(
        "--start",
        type=_parse_dt,
        metavar="DATETIME",
        help="Include only entries at or after this timestamp (ISO format).",
    )
    p.add_argument(
        "--end",
        type=_parse_dt,
        metavar="DATETIME",
        help="Include only entries at or before this timestamp (ISO format).",
    )
    p.add_argument(
        "--search", "-g",
        metavar="PATTERN",
        help="Only include entries matching this regex/keyword.",
    )
    p.add_argument(
        "--format", "-f",
        dest="fmt",
        default="text",
        choices=["text", "markdown", "json"],
        help="Report output format. Default: text",
    )
    p.add_argument(
        "--output", "-o",
        metavar="FILE",
        help="Save report to FILE instead of printing to stdout.",
    )
    p.add_argument(
        "--log-type", "-t",
        dest="log_type",
        metavar="TYPE",
        nargs="+",
        help=(
            "Only include entries from these log types. "
            "Choices: vmkernel hostd syslog fdm vobd vmware.log  "
            "(multiple values allowed, e.g. --log-type fdm vobd)"
        ),
    )
    p.add_argument(
        "--summary",
        action="store_true",
        help=(
            "Print one line per unique rule fired (deduped triage view). "
            "Shows rule ID, severity, category, hit count, and recommendation."
        ),
    )
    p.add_argument(
        "--findings-only",
        action="store_true",
        help="Print every individual finding (one line per matching log entry).",
    )
    p.add_argument(
        "--no-colour",
        action="store_true",
        help="Disable ANSI colour codes in text output.",
    )
    p.add_argument(
        "--version", "-V",
        action="version",
        version="vmware_diag 1.0.0",
    )
    return p


_SEV_COLOUR = {"ERROR": "\033[91m", "WARNING": "\033[93m", "INFO": "\033[96m"}
_RESET = "\033[0m"
_BOLD  = "\033[1m"


def _print_summary(findings: list) -> None:
    """
    Print one deduplicated line per unique rule fired, sorted by severity
    then hit count. Designed for fast triage of large log bundles.

    Example output:
      [CPU-003] ERROR    COMPUTE     3 hits  Host panic / PSOD
                → A kernel panic indicates a critical host failure. Collect...
    """
    if not findings:
        print("No findings detected.")
        return

    from collections import defaultdict
    # Group findings by rule_id, preserving first occurrence for metadata
    groups: dict = defaultdict(list)
    for f in findings:
        groups[f.rule.rule_id].append(f)

    # Sort: ERROR first, then WARNING, then by hit count descending
    sev_order = {"ERROR": 0, "WARNING": 1, "INFO": 2}
    sorted_rules = sorted(
        groups.items(),
        key=lambda kv: (sev_order.get(kv[1][0].severity, 9), -len(kv[1])),
    )

    W = 72
    print(f"\n{_BOLD}{'─' * W}{_RESET}")
    print(f"{_BOLD}  Diagnostic Summary  ({len(groups)} unique issue(s) across {len(findings)} finding(s)){_RESET}")
    print(f"{_BOLD}{'─' * W}{_RESET}\n")

    for rule_id, group in sorted_rules:
        rule  = group[0].rule
        count = len(group)
        col   = _SEV_COLOUR.get(rule.severity, "")
        sev   = f"{col}{rule.severity}{_RESET}"
        print(f"  [{rule_id}] {sev:<20}  {rule.category:<10}  {count} hit{'s' if count != 1 else '':1}  {rule.title}")
        # Wrap recommendation to 66 chars
        words, line_buf = rule.recommendation.split(), []
        lines: list[str] = []
        for w in words:
            if sum(len(x) + 1 for x in line_buf) + len(w) > 66:
                lines.append(" ".join(line_buf))
                line_buf = [w]
            else:
                line_buf.append(w)
        if line_buf:
            lines.append(" ".join(line_buf))
        for i, ln in enumerate(lines):
            prefix = "        → " if i == 0 else "          "
            print(f"{prefix}{ln}")
        # Show up to 3 sample timestamps
        samples = [
            f.entry.timestamp.strftime("%Y-%m-%dT%H:%M:%S") if f.entry.timestamp else "no-ts"
            for f in group[:3]
        ]
        print(f"        ↳ first seen: {', '.join(samples)}{'…' if count > 3 else ''}\n")

    print(f"{_BOLD}{'─' * W}{_RESET}\n")


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    # ── Parse ──────────────────────────────────────────────────────────────
    log_paths = [Path(p) for p in args.logs]
    missing = [str(p) for p in log_paths if not p.exists()]
    if missing:
        print(f"[ERROR] File(s) not found: {', '.join(missing)}", file=sys.stderr)
        return 1

    parser = LogParser()
    all_entries = parser.parse_files(log_paths)

    if not all_entries:
        print("[WARNING] No parseable log entries found in the supplied files.")
        return 0

    # ── Filter ─────────────────────────────────────────────────────────────
    lf = LogFilter(all_entries).severity(args.severity)
    if args.start or args.end:
        lf = lf.time_range(args.start, args.end)
    if args.search:
        lf = lf.search(args.search)
    if args.log_type:
        lf = lf.log_type(*args.log_type)
    filtered = lf.results()

    # ── Diagnose ───────────────────────────────────────────────────────────
    engine = DiagnosticEngine()
    findings = engine.analyse(filtered)

    # ── Report ─────────────────────────────────────────────────────────────
    reporter = Reporter(
        entries=filtered,
        findings=findings,
        log_files=[str(p) for p in log_paths],
    )

    if args.summary:
        _print_summary(findings)
        return 0

    if args.findings_only:
        if not findings:
            print("No findings detected.")
            return 0
        for f in findings:
            ts = f.entry.timestamp.strftime("%H:%M:%S") if f.entry.timestamp else "??:??:??"
            print(
                f"[{f.rule.rule_id}] {f.severity:<8}  {f.category:<10}  "
                f"line {f.entry.line_no:>5}  {ts}  {f.title}"
            )
        return 0

    if args.output:
        reporter.save(args.output, fmt=args.fmt)
    else:
        if args.fmt == "text":
            print(reporter.text(use_colour=not args.no_colour))
        elif args.fmt == "markdown":
            print(reporter.markdown())
        elif args.fmt == "json":
            print(reporter.json())

    return 0


if __name__ == "__main__":
    sys.exit(main())
