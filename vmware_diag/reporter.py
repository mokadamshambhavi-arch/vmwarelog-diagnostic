"""
vmware_diag/reporter.py
───────────────────────
Generate diagnostic summary reports in multiple formats.

Supported formats: text (default), json, markdown
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from .parser import LogEntry
from .diagnostics import Finding


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

_SEV_COLOUR = {
    "ERROR":   "\033[91m",   # bright red
    "WARNING": "\033[93m",   # bright yellow
    "INFO":    "\033[96m",   # cyan
    "DEBUG":   "\033[90m",   # dark grey
}
_RESET = "\033[0m"
_BOLD  = "\033[1m"


def _colourise(text: str, colour: str, use_colour: bool) -> str:
    return f"{colour}{text}{_RESET}" if use_colour else text


def _ts(ts: Optional[datetime]) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S") if ts else "no-timestamp"


# ──────────────────────────────────────────────────────────────────────────────
# Reporter
# ──────────────────────────────────────────────────────────────────────────────

class Reporter:
    """
    Build diagnostic reports from parsed entries and engine findings.

    Example
    -------
    r = Reporter(entries, findings)
    print(r.text())
    r.save("report.md", fmt="markdown")
    """

    def __init__(
        self,
        entries: list[LogEntry],
        findings: list[Finding],
        log_files: Optional[list[str]] = None,
    ):
        self.entries = entries
        self.findings = findings
        self.log_files = log_files or []
        self._generated_at = datetime.now(timezone.utc).replace(tzinfo=None)

    # ── Plain-text ────────────────────────────────────────────────────────

    def text(self, use_colour: bool = True) -> str:
        lines: list[str] = []
        W = 72

        def h1(t: str) -> str:
            return _colourise(f"\n{'═' * W}\n  {t}\n{'═' * W}", _BOLD, use_colour)

        def h2(t: str) -> str:
            return _colourise(f"\n  ── {t} ──", _BOLD, use_colour)

        lines.append(h1("VMware Log Diagnostic Report"))
        lines.append(f"  Generated : {self._generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        if self.log_files:
            lines.append(f"  Log files : {', '.join(self.log_files)}")
        lines.append(f"  Total entries parsed : {len(self.entries)}")

        # Severity summary
        sev_counts: Counter = Counter(e.severity for e in self.entries)
        lines.append(h2("Severity Breakdown"))
        for sev in ("ERROR", "WARNING", "INFO", "DEBUG", "UNKNOWN"):
            count = sev_counts.get(sev, 0)
            if count:
                colour = _SEV_COLOUR.get(sev, "")
                tag = _colourise(f"{sev:<10}", colour, use_colour)
                bar = "█" * min(count, 40)
                lines.append(f"    {tag}  {bar}  {count}")

        # Findings
        lines.append(h2(f"Diagnostic Findings  ({len(self.findings)} found)"))
        if not self.findings:
            lines.append("    ✓ No known issues detected.")
        else:
            cat_counts = Counter(f.category for f in self.findings)
            for cat, cnt in cat_counts.most_common():
                lines.append(f"\n    [{cat}]  {cnt} finding(s)")
                cat_findings = [f for f in self.findings if f.category == cat]
                # deduplicate by rule_id
                seen_rules: set = set()
                for finding in cat_findings:
                    rid = finding.rule.rule_id
                    sev_col = _SEV_COLOUR.get(finding.severity, "")
                    sev_tag = _colourise(finding.severity, sev_col, use_colour)
                    if rid not in seen_rules:
                        lines.append(f"      [{rid}] {sev_tag}  {finding.title}")
                        lines.append(f"        → {finding.recommendation}")
                        seen_rules.add(rid)
                    lines.append(
                        f"        line {finding.entry.line_no:>5}  "
                        f"{_ts(finding.entry.timestamp)}  {finding.context[:80]}"
                    )

        # Recent errors (up to 10)
        errors = [e for e in self.entries if e.severity == "ERROR"]
        if errors:
            lines.append(h2(f"Most Recent Errors  (showing up to 10 of {len(errors)})"))
            for e in errors[-10:]:
                lines.append(
                    f"    line {e.line_no:>5}  {_ts(e.timestamp):<22}  "
                    f"{e.source:<30}  {e.message[:60]}"
                )

        lines.append(f"\n{'─' * W}\n")
        return "\n".join(lines)

    # ── Markdown ──────────────────────────────────────────────────────────

    def markdown(self) -> str:
        lines: list[str] = []
        lines.append("# VMware Log Diagnostic Report\n")
        lines.append(f"**Generated:** {self._generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}  ")
        if self.log_files:
            lines.append(f"**Log files:** {', '.join(self.log_files)}  ")
        lines.append(f"**Total entries parsed:** {len(self.entries)}\n")

        lines.append("## Severity Breakdown\n")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        sev_counts: Counter = Counter(e.severity for e in self.entries)
        for sev in ("ERROR", "WARNING", "INFO", "DEBUG"):
            lines.append(f"| {sev} | {sev_counts.get(sev, 0)} |")
        lines.append("")

        lines.append(f"## Diagnostic Findings ({len(self.findings)} found)\n")
        if not self.findings:
            lines.append("✅ No known issues detected.\n")
        else:
            seen_rules: set = set()
            for finding in self.findings:
                rid = finding.rule.rule_id
                if rid in seen_rules:
                    continue
                seen_rules.add(rid)
                lines.append(f"### [{rid}] {finding.title}")
                lines.append(f"**Category:** {finding.category}  **Severity:** {finding.severity}\n")
                lines.append(f"> {finding.recommendation}\n")
                # Table of matching lines
                matches = [f for f in self.findings if f.rule.rule_id == rid]
                lines.append("| Line | Timestamp | Excerpt |")
                lines.append("|------|-----------|---------|")
                for m in matches[:10]:
                    lines.append(
                        f"| {m.entry.line_no} | {_ts(m.entry.timestamp)} "
                        f"| {m.context[:80]} |"
                    )
                lines.append("")

        return "\n".join(lines)

    # ── JSON ──────────────────────────────────────────────────────────────

    def json(self) -> str:
        sev_counts: Counter = Counter(e.severity for e in self.entries)
        data = {
            "generated_at": self._generated_at.isoformat(),
            "log_files": self.log_files,
            "total_entries": len(self.entries),
            "severity_counts": dict(sev_counts),
            "findings_count": len(self.findings),
            "findings": [
                {
                    "rule_id": f.rule.rule_id,
                    "category": f.category,
                    "severity": f.severity,
                    "title": f.title,
                    "recommendation": f.recommendation,
                    "line_no": f.entry.line_no,
                    "timestamp": _ts(f.entry.timestamp),
                    "log_type": f.entry.log_type,
                    "excerpt": f.context,
                }
                for f in self.findings
            ],
        }
        return json.dumps(data, indent=2)

    # ── Save ──────────────────────────────────────────────────────────────

    def save(self, path: str, fmt: str = "text") -> None:
        """Write report to *path* in the given format (text|markdown|json)."""
        content_map = {
            "text":     lambda: self.text(use_colour=False),
            "markdown": self.markdown,
            "json":     self.json,
        }
        if fmt not in content_map:
            raise ValueError(f"Unknown format '{fmt}'. Choose from: {list(content_map)}")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content_map[fmt]())
        print(f"Report saved → {path}")
