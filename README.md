# vmware-diag

**VMware ESXi log diagnostic toolkit** — parse, filter, and analyse `vmkernel`, `hostd`, and syslog/vpxa log files from the command line or Python.

## Features

- **Auto-detects** vmkernel, hostd, and generic syslog/vpxa formats
- **Filters** by severity level, time range, or keyword/regex
- **Diagnoses** 19 known VMware failure patterns across Storage, Memory, Compute, Network, Security, and HA categories
- **Reports** in colour terminal text, Markdown, or JSON
- **Zero dependencies** — pure Python 3.9+ stdlib only

---

## Installation

```bash
# Clone / copy the project folder, then:
pip install -e .
```

No external packages required.

---

## CLI Usage

```bash
# Basic scan (WARNING and above)
python -m vmware_diag vmkernel.log hostd.log

# Errors only, save as Markdown
python -m vmware_diag vmkernel.log --severity ERROR --format markdown --output report.md

# Filter to a 5-minute window
python -m vmware_diag vmkernel.log \
    --start "2024-03-15T08:00:00" \
    --end   "2024-03-15T08:05:00"

# Search for APD events, output JSON
python -m vmware_diag vmkernel.log --search APD --format json

# Quick findings-only summary
python -m vmware_diag vmkernel.log hostd.log --findings-only

# Disable colour (for piping / CI)
python -m vmware_diag vmkernel.log --no-colour | tee report.txt
```

### CLI flags

| Flag | Default | Description |
|------|---------|-------------|
| `LOG_FILE …` | — | One or more log files |
| `--severity LEVEL` | `WARNING` | Min level: DEBUG / INFO / WARNING / ERROR |
| `--start DATETIME` | — | ISO datetime lower bound |
| `--end DATETIME` | — | ISO datetime upper bound |
| `--search PATTERN` | — | Regex / keyword filter |
| `--log-type TYPE …` | — | Only include entries from these log types: vmkernel hostd syslog fdm vobd vmware.log |
| `--format` | `text` | `text` / `markdown` / `json` |
| `--output FILE` | stdout | Save report to file |
| `--summary` | — | One line per unique rule fired, sorted by severity — fast triage view |
| `--findings-only` | — | Every individual finding, one line per matching log entry |
| `--no-colour` | — | Strip ANSI codes |

---

## Python API

```python
from vmware_diag import LogParser, LogFilter, DiagnosticEngine, Reporter
from datetime import datetime

# 1. Parse
entries = LogParser().parse_files(["vmkernel.log", "hostd.log"])

# 2. Filter
filtered = (
    LogFilter(entries)
    .severity("WARNING")
    .time_range(
        start=datetime(2024, 3, 15, 8, 0),
        end=datetime(2024, 3, 15, 8, 10),
    )
    .search("APD|memory")
    .results()
)

# 3. Diagnose
findings = DiagnosticEngine().analyse(filtered)

# 4. Report
r = Reporter(filtered, findings, log_files=["vmkernel.log"])
print(r.text())          # colour terminal output
r.save("report.md", fmt="markdown")
r.save("report.json", fmt="json")
```

### LogEntry fields

| Field | Type | Description |
|-------|------|-------------|
| `timestamp` | `datetime \| None` | Parsed UTC timestamp |
| `severity` | `str` | ERROR / WARNING / INFO / DEBUG |
| `source` | `str` | cpu+thread tag or hostd subsystem |
| `message` | `str` | Log message body |
| `log_type` | `str` | vmkernel / hostd / syslog |
| `line_no` | `int` | Line number in source file |
| `raw` | `str` | Original unmodified line |

---

## Diagnostic Rules

| Rule ID | Category | Detects |
|---------|----------|---------|
| STOR-001 | STORAGE | All Paths Down (APD) |
| STOR-002 | STORAGE | SCSI / NMP path failures |
| STOR-003 | STORAGE | VMFS degraded / datastore inaccessible |
| STOR-004 | STORAGE | iSCSI connection dropped |
| MEM-001 | MEMORY | Host out-of-memory |
| MEM-002 | MEMORY | Kernel heap exhaustion |
| MEM-003 | MEMORY | Memory balloon driver missing |
| CPU-001 | COMPUTE | CPU overcommit threshold |
| CPU-002 | COMPUTE | NMI / hardware fault |
| CPU-003 | COMPUTE | Host panic / PSOD |
| NET-001 | NETWORK | Physical NIC link down |
| NET-002 | NETWORK | SSL/TLS certificate errors |
| NET-003 | NETWORK | NIC queue stuck / watchdog reset |
| SEC-001 | SECURITY | Authentication failures |
| SEC-002 | SECURITY | Session ticket / token expiry |
| HA-001 | HA | vMotion / migration failure |
| HA-002 | HA | vSAN object degraded |
| HA-003 | HA | Lost connection to VM |
| HA-004 | HA | vSAN rebuild / resync in progress |
| HA-005 | HA | vSphere HA master election failure |

---

## Running Tests

```bash
python -m pytest tests/ -v
```

---

## Project Structure

```
vmware_diag/
├── vmware_diag/
│   ├── __init__.py       # Public API
│   ├── __main__.py       # CLI entry point
│   ├── parser.py         # Log parsing engine
│   ├── filters.py        # Chainable filter API
│   ├── diagnostics.py    # Rule-based diagnostic engine
│   └── reporter.py       # Report generation (text/markdown/json)
├── tests/
│   └── test_vmware_diag.py
├── samples/
│   ├── vmkernel.log
│   └── hostd.log
├── pyproject.toml
└── README.md
```
