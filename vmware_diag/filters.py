"""
vmware_diag/filters.py
──────────────────────
Filter and search helpers for LogEntry lists.

Usage:
    from vmware_diag.filters import LogFilter
    lf = LogFilter(entries)
    results = lf.severity("ERROR").time_range(start, end).search("APD").results()
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from .parser import LogEntry, SEVERITY_RANK


class LogFilter:
    """
    Chainable filter API for lists of LogEntry objects.

    Example
    -------
    results = (
        LogFilter(entries)
        .severity("ERROR")
        .time_range(datetime(2024,3,15,8,0), datetime(2024,3,15,8,5))
        .search("APD")
        .results()
    )
    """

    def __init__(self, entries: list[LogEntry]):
        self._entries = list(entries)

    # ── Severity ──────────────────────────────────────────────────────────

    def severity(self, min_level: str = "WARNING") -> "LogFilter":
        """
        Keep entries at or above *min_level*.
        Order: DEBUG < INFO < WARNING < ERROR
        """
        threshold = SEVERITY_RANK.get(min_level.upper(), 0)
        self._entries = [e for e in self._entries if e.severity_rank >= threshold]
        return self

    def exact_severity(self, level: str) -> "LogFilter":
        """Keep only entries whose severity exactly matches *level*."""
        lvl = level.upper()
        self._entries = [e for e in self._entries if e.severity == lvl]
        return self

    # ── Time range ────────────────────────────────────────────────────────

    def time_range(
        self,
        start: Optional[datetime] = None,
        end: Optional[datetime] = None,
    ) -> "LogFilter":
        """Keep entries whose timestamp falls within [start, end] (inclusive)."""
        if start:
            self._entries = [
                e for e in self._entries
                if e.timestamp is None or e.timestamp >= start
            ]
        if end:
            self._entries = [
                e for e in self._entries
                if e.timestamp is None or e.timestamp <= end
            ]
        return self

    # ── Text search ───────────────────────────────────────────────────────

    def search(self, pattern: str, case_sensitive: bool = False) -> "LogFilter":
        """Keep entries matching a regex or plain-text *pattern*."""
        flags = 0 if case_sensitive else re.IGNORECASE
        rx = re.compile(pattern, flags)
        self._entries = [e for e in self._entries if rx.search(e.raw)]
        return self

    def exclude(self, pattern: str, case_sensitive: bool = False) -> "LogFilter":
        """Remove entries matching *pattern*."""
        flags = 0 if case_sensitive else re.IGNORECASE
        rx = re.compile(pattern, flags)
        self._entries = [e for e in self._entries if not rx.search(e.raw)]
        return self

    # ── Log-type ──────────────────────────────────────────────────────────

    def log_type(self, *types: str) -> "LogFilter":
        """
        Keep entries from specific log types.

        Known types: vmkernel, hostd, syslog, fdm, vobd, vmware.log
        Multiple types are OR'd together:
            LogFilter(entries).log_type("fdm", "vobd")
        """
        wanted = {t.lower() for t in types}
        self._entries = [e for e in self._entries if e.log_type in wanted]
        return self

    # ── Finalise ──────────────────────────────────────────────────────────

    def results(self) -> list[LogEntry]:
        return self._entries

    def __len__(self) -> int:
        return len(self._entries)
