"""
vmware_diag
───────────
VMware ESXi log diagnostic toolkit.

Quick start
-----------
from vmware_diag import LogParser, LogFilter, DiagnosticEngine, Reporter

entries  = LogParser().parse_files(["vmkernel.log", "hostd.log"])
entries  = LogFilter(entries).severity("WARNING").results()
findings = DiagnosticEngine().analyse(entries)
print(Reporter(entries, findings).text())
"""

from .parser      import LogParser, LogEntry
from .filters     import LogFilter
from .diagnostics import DiagnosticEngine, Finding
from .reporter    import Reporter

__all__ = [
    "LogParser", "LogEntry",
    "LogFilter",
    "DiagnosticEngine", "Finding",
    "Reporter",
]
__version__ = "1.0.0"
