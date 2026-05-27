"""
vmware_diag/parser.py
─────────────────────
Core parsing engine for VMware ESXi log formats.

Supports:
  - vmkernel with severity token       ESXi 6/7 standard format
  - vmkernel without severity token    severity inferred from message
  - vmkernel without timestamp         crash dumps and KB excerpts
  - hostd modern                       ESXi 6/7 ISO-8601 format
  - hostd legacy                       ESX 3.x/4.x bracket format
  - ESXi 8.0 vmsyslogd                 Er()/Wa()/In() abbreviated severity
  - fdm.log                            HA election and heartbeat logs
  - vobd.log                           VMkernel observation events
  - esxupdate / syslog services        patch tooling and service logs
  - vmware.log                         per-VM VMX process log
  - syslog ISO-8601 and BSD            vpxa, vmware-authd

Usage (as a module):
    from vmware_diag.parser import LogParser
    parser = LogParser()
    entries = parser.parse_file("vmkernel.log")
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional


# ──────────────────────────────────────────────────────────────────────────────
# Data model
# ──────────────────────────────────────────────────────────────────────────────

SEVERITY_RANK = {"ERROR": 3, "WARNING": 2, "INFO": 1, "DEBUG": 0, "UNKNOWN": -1}


@dataclass
class LogEntry:
    """One parsed log line."""

    timestamp: Optional[datetime]
    severity: str          # ERROR | WARNING | INFO | DEBUG | UNKNOWN
    source: str            # subsystem / cpu+thread tag
    message: str
    raw: str               # original line
    line_no: int
    log_type: str          # vmkernel | hostd | syslog

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, -1)

    def matches(self, pattern: re.Pattern) -> bool:
        return bool(pattern.search(self.raw))


# ──────────────────────────────────────────────────────────────────────────────
# Format detectors & line parsers
# ──────────────────────────────────────────────────────────────────────────────

# ── vmkernel format 1: timestamp + cpu:tid + explicit severity token ──────────
# 2024-03-15T08:00:01.234Z cpu0:12345)WARNING: ScsiDeviceIO: msg
_RE_VMKERNEL_SEV = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+"
    r"(?P<src>cpu\d+:\d+)\)"
    r"(?P<sev>ERROR|WARNING|INFO|DEBUG|VERBOSE):\s*"
    r"(?P<msg>.+)$",
    re.IGNORECASE,
)

# ── vmkernel format 2: timestamp + cpu:tid, NO severity token (Gap 1) ────────
# Real examples from KB articles and community forums:
#   2016-02-05T07:30:47.330Z cpu0:190610)StorageApdHandler: 745: Freeing APD Handle []
#   2014-03-14T12:29:26.458Z cpu0:32821)NMP: nmp_ThrottleLogForDevice:2321: Cmd ...
#   2014-03-14T12:29:38.060Z cpu0:219602)VMW_SATP_ALUA: satp_alua_issueCommandOnPath:...
# Severity is inferred from message content; defaults to INFO.
_RE_VMKERNEL_NOSEV = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+"
    r"(?P<src>cpu\d+:\d+)\)"
    r"(?P<msg>\S.+)$",
)

# ── vmkernel format 3: NO timestamp, with or without severity (Gap 2) ────────
# Lines from crash dumps, KB article excerpts, and legacy ESX logs:
#   cpu1:2049)WARNING: NMP: nmp_IssueCommandToDevice:...
#   cpu2:2127)ScsiDeviceIO: 2316: Cmd(0x4124403c1fc0) ...
_RE_VMKERNEL_NOTS = re.compile(
    r"^(?P<src>cpu\d+:\d+)\)"
    r"(?:(?P<sev>ERROR|WARNING|INFO|DEBUG|VERBOSE):\s*)?"
    r"(?P<msg>\S.+)$",
    re.IGNORECASE,
)

# ── hostd modern: ISO-8601 ts + severity word + hostd[pid] + [... sub=X] ─────
# 2024-03-15T08:00:00.500Z info hostd[123456] [Originator@6876 sub=Libs] msg
_RE_HOSTD_MODERN = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+"
    r"(?P<sev>error|warning|info|debug|verbose)\s+"
    r"(?P<proc>hostd\[\d+\])\s+"
    r"\[.*?sub=(?P<sub>\w+)\]\s*"
    r"(?P<msg>.+)$",
    re.IGNORECASE,
)

# ── hostd legacy: bracket-wrapped format from ESX 3.x / 4.x (Gap 3) ─────────
# [2008-07-17 23:57:30.128 'FirewallSystem' 3076445088 error] Failed to update...
# [2008-03-09 22:43:35.924 'ha-eventmgr' 84503472 info] Event 2053 : User root@...
_RE_HOSTD_LEGACY = re.compile(
    r"^\[(?P<ts>\d{4}-\d{2}-\d{2} [\d:.]+)\s+"
    r"'(?P<sub>[^']+)'\s+"
    r"\d+\s+"
    r"(?P<sev>error|warning|info|debug|verbose|trivia)\]\s*"
    r"(?P<msg>.+)$",
    re.IGNORECASE,
)

# ── ESXi 8.0 vmsyslogd format (Gap 4) ────────────────────────────────────────
# Official Broadcom ABNF spec (KB 421596 / TechDocs 8.0):
#   TIMESTAMP SEVERITY APP-NAME[PROC-ID]: MSG
# Severity is a 2-char abbreviation + numeric PRI in parens:
#   Em Al Cr Er Wa No In Db
# vmkernel lines embed the cpu:tid) tag inside MSG:
#   2024-01-15T09:12:05.217Z Er(182) vmkernel: cpu1:2098100)StorageApdHandler: ...
# Other services (hostd, vobd, etc.) drop the cpu:tid:
#   2024-01-15T09:12:12.003Z Er(163) Hostd[2098450]: [Originator@6876 sub=Default] ...
#   2024-01-15T09:12:13.201Z In(14) vobd[2097521]: [UserLevelCorrelator] ...
_RE_ESXI8 = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+"
    r"(?P<sev>Em|Al|Cr|Er|Wa|No|In|Db)\(\d+\)\+?\s+"
    r"(?P<app>[A-Za-z]\w*)\[?(?P<pid>\d+)?\]?\s*:\s*"
    r"(?P<msg>.+)$",
)

# Mapping from ESXi 8.0 2-char codes to normalised severity strings
_ESXI8_SEV = {
    "Em": "ERROR",    # Emergency
    "Al": "ERROR",    # Alert
    "Cr": "ERROR",    # Critical
    "Er": "ERROR",    # Error
    "Wa": "WARNING",  # Warning
    "No": "INFO",     # Notice
    "In": "INFO",     # Informational
    "Db": "DEBUG",    # Debug
}

# ── syslog / vpxa / vmware-authd ─────────────────────────────────────────────
# 2024-03-15T08:00:01Z WARNING vpxa: ...
# Aug 25 06:01:10 hostname vmware-hostd[1863]: Rejected password for user ...
_RE_SYSLOG_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.\d]*Z?)?)\s+"
    r"(?P<sev>ERROR|WARNING|INFO|DEBUG|VERBOSE|WARN|ERR|CRITICAL)\s+"
    r"(?P<msg>.+)$",
    re.IGNORECASE,
)

_RE_SYSLOG_BSD = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+"                              # hostname
    r"(?P<proc>vmware-\w+\[\d+\]|\w+)\s*:\s*"
    r"(?P<msg>.+)$",
)

# ── vmware.log (VM log) format (Gap 5) ───────────────────────────────────────
# Per-VM vmware.log written by the VMX process. Two variants:
#
# With BSD-style timestamp and thread label:
#   Jul 14 01:20:22.897: vmx| Turning off snapshot info cache.
#   Jul 14 01:20:23.974: vcpu-0| <<< Log Throttled >>>
#
# Without timestamp (startup / crash lines):
#   vmx| [msg.disk.configureDiskError] Reason: Failed to lock the file.
#   vmx| Msg_Post: Error
#
# Sources: VMware KB 1019064, KB 1033571, VMware Communities thread 330530
_RE_VMX_TS = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:.]+):\s+"
    r"(?P<thread>vmx|vcpu-\d+|svga|vmei|vthread-\d+)\|\s*"
    r"(?P<msg>.+)$",
)

_RE_VMX_NOTS = re.compile(
    r"^(?P<thread>vmx|vcpu-\d+|svga|vmei|vthread-\d+)\|\s+"
    r"(?P<msg>.+)$",
)

_SEV_ALIASES = {
    "WARN": "WARNING",
    "ERR": "ERROR",
    "CRITICAL": "ERROR",
    "VERBOSE": "DEBUG",
    "TRIVIA": "DEBUG",
}

# ── fdm.log (vSphere HA Fault Domain Manager) format (Gap 6) ─────────────────
# Used by HA election, heartbeat, cluster state machine. Bracket-threaded format:
#   2013-08-04T20:45:06.190Z [FFC2AB90 error 'Election' opID=SWI-6fd0b774] msg
#   2013-06-11T11:11:08.743Z [2CC01B90 info 'Election'] MasterShutdown
#   2013-06-11T11:11:09.039Z [FFF15B90 verbose 'Cluster' opID=SWI-f6258ec6] msg
# Sources: VMware Communities threads 453682, 405095, 544406, 445122
_RE_FDM = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+"
    r"\[[\dA-Fa-f]+\s+"
    r"(?P<sev>error|warning|info|verbose|debug)"
    r"(?:\s+'(?P<subsys>[^']+)')?"
    r"(?:\s+opID=\S+)?\]\s*"
    r"(?P<msg>.+)$",
    re.IGNORECASE,
)

# ── vobd.log (VMkernel Observation) format (Gap 7) ───────────────────────────
# Timestamp followed by colon, then correlator tag in brackets, uptime in us,
# then vob event name in brackets, then message:
#   2015-08-12T15:45:07.712Z: [iscsiCorrelator] 10272162267932us: [vob.iscsi.target.async.event] msg
#   2018-12-28T11:17:56.077Z: [APDCorrelator] 2034244476342us: [vob.storage.apd.start] msg
# Sources: VMware Communities threads 518097, 602893
_RE_VOBD = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+Z):\s+"
    r"\[(?P<correlator>\w+)\]\s+"
    r"\d+us:\s+"
    r"\[(?P<event>vob\.\S+)\]\s*"
    r"(?P<msg>.+)$",
)

# ── esxupdate.log / syslog service format (Gap 8) ────────────────────────────
# Used by patch/update tooling and various syslog-emitting services:
#   2021-10-25T17:02:30Z esxupdate: 2336641: vmware.runcommand: INFO: msg
#   YYYY-MM-DDTHH:MM:SSZ service_name: pid: component: SEVERITY: msg
_RE_ESXUPDATE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+"
    r"(?P<svc>\w[\w.-]*):\s+"
    r"(?:\d+:\s+)?"              # optional pid/seq
    r"(?:[\w.]+:\s+)?"           # optional component
    r"(?P<sev>INFO|WARNING|ERROR|DEBUG|CRITICAL):\s+"
    r"(?P<msg>.+)$",
    re.IGNORECASE,
)

# Keywords used to infer severity on no-severity vmkernel lines
_INFER_ERROR   = re.compile(r"\b(error|failed|failure|panic|fatal|abort|corrupt|inaccessible|dead|rejected|denied|alert)\b", re.IGNORECASE)
_INFER_WARNING = re.compile(r"\b(warning|timeout|retry|degraded|lost|exceeded|drop|locked up|stuck)\b", re.IGNORECASE)


def _normalise_sev(raw: str) -> str:
    up = raw.upper()
    return _SEV_ALIASES.get(up, up)


def _infer_sev(msg: str) -> str:
    """Infer severity from message content when no token is present."""
    if _INFER_ERROR.search(msg):
        return "ERROR"
    if _INFER_WARNING.search(msg):
        return "WARNING"
    return "INFO"


def _parse_ts(ts_str: str) -> Optional[datetime]:
    """Try several timestamp format variants."""
    ts_str = ts_str.rstrip("Z").replace("T", " ")
    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
    ):
        try:
            return datetime.strptime(ts_str, fmt)
        except ValueError:
            continue
    return None


def _detect_and_parse(line: str, line_no: int) -> Optional[LogEntry]:
    """
    Try each format in priority order; return LogEntry or None.

    Priority:
      1.  ESXi 8.0 vmsyslogd        (TIMESTAMP SEV(PRI) APP[PID]: MSG)
      2.  fdm.log                   (TIMESTAMP [threadid severity 'subsystem'] msg)
      3.  vobd.log                  (TIMESTAMP: [Correlator] Nus: [vob.event] msg)
      4.  esxupdate / syslog svc    (TIMESTAMP service: [pid:] SEV: msg)
      5.  vmkernel with severity    (TIMESTAMP cpu:tid)WARNING/ERROR/INFO: msg)
      6.  hostd modern              (TIMESTAMP severity hostd[pid] [sub=X] msg)
      7.  hostd legacy              ([YYYY-MM-DD ts 'subsystem' tid severity] msg)
      8.  syslog ISO-8601           (TIMESTAMP SEVERITY msg)
      9.  vmkernel no severity      (TIMESTAMP cpu:tid)Module: msg — severity inferred)
      10. syslog BSD                (Mon DD HH:MM:SS hostname proc: msg)
      11. vmware.log with timestamp (Mon DD HH:MM:SS.mmm: vmx| msg)
      12. vmware.log no timestamp   (vmx| msg)
      13. vmkernel no timestamp     (cpu:tid)WARNING/ERROR/INFO: msg — no ts)
    """

    # 1. ESXi 8.0: TIMESTAMP Er(163) App[pid]: msg
    m = _RE_ESXI8.match(line)
    if m:
        app = m["app"].lower()
        msg_raw = m["msg"].strip()
        cpu_m = re.match(r"(cpu\d+:\d+)\)(.+)", msg_raw)
        if cpu_m:
            source = cpu_m.group(1)
            message = cpu_m.group(2).strip()
        else:
            pid = m["pid"] or ""
            source = f"{m['app']}[{pid}]" if pid else m["app"]
            message = msg_raw
        log_type = "vmkernel" if app == "vmkernel" else "hostd" if "hostd" in app else "syslog"
        return LogEntry(
            timestamp=_parse_ts(m["ts"]),
            severity=_ESXI8_SEV.get(m["sev"], "INFO"),
            source=source,
            message=message,
            raw=line,
            line_no=line_no,
            log_type=log_type,
        )

    # 2. fdm.log: TIMESTAMP [threadid severity 'subsystem' opID=...] msg
    m = _RE_FDM.match(line)
    if m:
        subsys = m["subsys"] or "fdm"
        return LogEntry(
            timestamp=_parse_ts(m["ts"]),
            severity=_normalise_sev(m["sev"]),
            source=f"fdm[{subsys}]",
            message=m["msg"].strip(),
            raw=line,
            line_no=line_no,
            log_type="fdm",
        )

    # 3. vobd.log: TIMESTAMP: [Correlator] Nus: [vob.event.name] msg
    m = _RE_VOBD.match(line)
    if m:
        return LogEntry(
            timestamp=_parse_ts(m["ts"]),
            severity=_infer_sev(m["msg"]),
            source=f"vobd[{m['correlator']}]",
            message=f"[{m['event']}] {m['msg'].strip()}",
            raw=line,
            line_no=line_no,
            log_type="vobd",
        )

    # 4. esxupdate.log / syslog service: TIMESTAMP svc: [pid:] [component:] SEV: msg
    m = _RE_ESXUPDATE.match(line)
    if m:
        return LogEntry(
            timestamp=_parse_ts(m["ts"]),
            severity=_normalise_sev(m["sev"]),
            source=m["svc"],
            message=m["msg"].strip(),
            raw=line,
            line_no=line_no,
            log_type="syslog",
        )

    # 5. vmkernel 7.x with timestamp + explicit severity token
    m = _RE_VMKERNEL_SEV.match(line)
    if m:
        return LogEntry(
            timestamp=_parse_ts(m["ts"]),
            severity=_normalise_sev(m["sev"]),
            source=m["src"],
            message=m["msg"].strip(),
            raw=line,
            line_no=line_no,
            log_type="vmkernel",
        )

    # 6. hostd modern
    m = _RE_HOSTD_MODERN.match(line)
    if m:
        return LogEntry(
            timestamp=_parse_ts(m["ts"]),
            severity=_normalise_sev(m["sev"]),
            source=f"{m['proc']}[sub={m['sub']}]",
            message=m["msg"].strip(),
            raw=line,
            line_no=line_no,
            log_type="hostd",
        )

    # 7. hostd legacy [YYYY-MM-DD … severity] msg
    m = _RE_HOSTD_LEGACY.match(line)
    if m:
        return LogEntry(
            timestamp=_parse_ts(m["ts"]),
            severity=_normalise_sev(m["sev"]),
            source=f"hostd[sub={m['sub']}]",
            message=m["msg"].strip(),
            raw=line,
            line_no=line_no,
            log_type="hostd",
        )

    # 8. syslog ISO-8601
    m = _RE_SYSLOG_ISO.match(line)
    if m:
        return LogEntry(
            timestamp=_parse_ts(m["ts"]),
            severity=_normalise_sev(m["sev"]),
            source="syslog",
            message=m["msg"].strip(),
            raw=line,
            line_no=line_no,
            log_type="syslog",
        )

    # 9. vmkernel: timestamp present, no severity token (Gap 1)
    m = _RE_VMKERNEL_NOSEV.match(line)
    if m:
        msg = m["msg"].strip()
        return LogEntry(
            timestamp=_parse_ts(m["ts"]),
            severity=_infer_sev(msg),
            source=m["src"],
            message=msg,
            raw=line,
            line_no=line_no,
            log_type="vmkernel",
        )

    # 10. syslog BSD (Aug 25 06:01:10 hostname vmware-hostd[pid]: msg)
    m = _RE_SYSLOG_BSD.match(line)
    if m:
        msg = m["msg"].strip()
        sev = _infer_sev(msg)
        return LogEntry(
            timestamp=None,   # BSD timestamps lack year; skip full parse
            severity=sev,
            source=m["proc"],
            message=msg,
            raw=line,
            line_no=line_no,
            log_type="syslog",
        )

    # 11. vmware.log (VM log): BSD timestamp + vmx|vcpu-N| thread label (Gap 5)
    #    Jul 14 01:20:22.897: vmx| Turning off snapshot info cache.
    #    Jul 14 01:20:23.974: vcpu-0| <<< Log Throttled >>>
    m = _RE_VMX_TS.match(line)
    if m:
        msg = m["msg"].strip()
        return LogEntry(
            timestamp=None,   # no year in VMX BSD timestamp
            severity=_infer_sev(msg),
            source=m["thread"],
            message=msg,
            raw=line,
            line_no=line_no,
            log_type="vmware.log",
        )

    # 12. vmware.log: no timestamp, bare thread label (startup / crash lines)
    #    vmx| [msg.disk.configureDiskError] Reason: Failed to lock the file.
    #    vmx| Msg_Post: Error
    m = _RE_VMX_NOTS.match(line)
    if m:
        msg = m["msg"].strip()
        return LogEntry(
            timestamp=None,
            severity=_infer_sev(msg),
            source=m["thread"],
            message=msg,
            raw=line,
            line_no=line_no,
            log_type="vmware.log",
        )

    # 13. vmkernel: no timestamp, optional severity (Gap 2)
    m = _RE_VMKERNEL_NOTS.match(line)
    if m:
        raw_sev = m["sev"]
        msg = m["msg"].strip()
        severity = _normalise_sev(raw_sev) if raw_sev else _infer_sev(msg)
        return LogEntry(
            timestamp=None,
            severity=severity,
            source=m["src"],
            message=msg,
            raw=line,
            line_no=line_no,
            log_type="vmkernel",
        )

    return None


# ──────────────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────────────

class LogParser:
    """
    Parse one or many VMware log files into LogEntry objects.

    Example
    -------
    parser = LogParser()
    entries = parser.parse_file("vmkernel.log")
    filtered = [e for e in entries if e.severity == "ERROR"]
    """

    def parse_lines(
        self, lines: Iterator[str], source_name: str = "<stream>"
    ) -> list[LogEntry]:
        """Parse an iterable of raw log lines."""
        results: list[LogEntry] = []
        for i, raw in enumerate(lines, start=1):
            line = raw.rstrip("\n")
            entry = _detect_and_parse(line, i)
            if entry:
                results.append(entry)
            # Unparseable lines are silently skipped (noise / continuation lines)
        return results

    def parse_file(self, path) -> list[LogEntry]:
        """Parse a log file from disk, auto-detecting encoding."""
        path = Path(path)
        with path.open(encoding="utf-8", errors="replace") as fh:
            return self.parse_lines(fh, source_name=path.name)

    def parse_files(self, paths) -> list[LogEntry]:
        """Parse multiple files and return a combined, time-sorted list."""
        all_entries: list[LogEntry] = []
        for p in paths:
            all_entries.extend(self.parse_file(p))
        all_entries.sort(key=lambda e: (e.timestamp or datetime.min, e.line_no))
        return all_entries
