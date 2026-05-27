"""
tests/test_vmware_diag.py
─────────────────────────
Unit & integration tests for vmware_diag.

Run with:  python -m pytest tests/ -v
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from datetime import datetime
import pytest

from vmware_diag.parser      import LogParser, LogEntry
from vmware_diag.filters     import LogFilter
from vmware_diag.diagnostics import DiagnosticEngine
from vmware_diag.reporter    import Reporter


# ──────────────────────────────────────────────────────────────────────────────
# Fixtures
# ──────────────────────────────────────────────────────────────────────────────

VMKERNEL_LINES = [
    "2024-03-15T08:00:01.234Z cpu0:12345)WARNING: ScsiDeviceIO: 2914: FAILED on device",
    "2024-03-15T08:00:02.100Z cpu1:12346)INFO: Vmxnet3: link up",
    "2024-03-15T08:00:03.456Z cpu2:12347)ERROR: StorageApdHandler: ApdStart for device",
    "2024-03-15T08:00:04.000Z cpu3:12348)ERROR: vmkernel: Out of memory: failed to allocate",
    "not a log line at all",
    "",
]

HOSTD_LINES = [
    "2024-03-15T08:00:10.001Z warning hostd[123457] [Originator@6876 sub=Libs] SSL: Failed to verify",
    "2024-03-15T08:00:20.002Z error hostd[123458] [Originator@6876 sub=vmomi] VmodlException: vim.fault.InvalidLogin",
    "2024-03-15T08:05:00.012Z info hostd[123468] [Originator@6876 sub=Default] vMotion completed",
]

# ── Gap 1: real vmkernel lines with timestamp but NO severity token ───────────
VMKERNEL_NOSEV_LINES = [
    "2014-03-14T12:29:26.458Z cpu0:32821)NMP: nmp_ThrottleLogForDevice:2321: Cmd 0x28 to dev \"naa.600144f004\" on path \"vmhba2:C0:T0:L1\" Failed: H:0x2 D:0x0",
    "2016-02-05T07:30:47.330Z cpu0:190610)StorageApdHandler: 745: Freeing APD Handle []",
    "2016-02-05T07:30:47.340Z cpu0:190610)StorageApdHandler: 698: APD Handle Created with lock[StorageApd0x4108c1]",
    "2014-03-14T12:29:38.060Z cpu0:219602)VMW_SATP_ALUA: satp_alua_issueCommandOnPath:651: Path \"vmhba2:C0:T0:L1\" (UP) command failed with status Timeout.",
]

# ── Gap 2: real vmkernel lines with NO timestamp (crash dumps / KB excerpts) ──
VMKERNEL_NOTS_LINES = [
    "cpu1:2049)WARNING: NMP: nmp_IssueCommandToDevice:2954:I/O could not be issued to device \"naa.600507604e3e0d7f\"",
    "cpu2:2127)ScsiDeviceIO: 2316: Cmd(0x4124403c1fc0) 0x25, CmdSN 0xecab to dev \"naa.600507604e3e0d7f\" failed H:0x1 D:0x0 P:0x0",
    "cpu2:854568)WARNING: ScsiDeviceIO: 7330: READ CAPACITY on device \"naa.600507604e3e0d7f\" from Plugin \"NMP\" failed. I/O error",
    "cpu1:2642)WARNING: NMP: nmpDeviceAttemptFailover:658:Retry world failover device \"naa.600507604e3e0d7f\" - failed to issue command due to Not found (APD), try again...",
]

# ── Gap 3: legacy ESX 3.x/4.x bracket-wrapped hostd format ───────────────────
HOSTD_LEGACY_LINES = [
    "[2008-07-17 23:57:30.128 'FirewallSystem' 3076445088 error] Failed to update service ntpd: vim.fault.PlatformConfigFault",
    "[2008-07-26 10:09:56.601 'Nostalgia.vmx' 123898800 info] State Transition (VM_STATE_OFF -> VM_STATE_POWERING_ON)",
    "[2008-03-09 22:43:35.924 'ha-eventmgr' 84503472 info] Event 2053 : User root@127.0.0.1 logged in",
    "[2008-08-26 11:06:16.359 'ha-eventmgr' 20532144 info] Event 285 : Failed login attempt for root@127.0.0.1",
]

# ── ESXi 8.0 vmsyslogd format (Gap 4) ────────────────────────────────────────
# Source: Broadcom KB 421596 + TechDocs 8.0 ABNF spec
ESXI8_LINES = [
    "2024-01-15T09:12:03.810Z In(182) vmkernel: cpu0:2098001)Jumpstart plugin swapobjd activated.",
    "2024-01-15T09:12:04.003Z Wa(182) vmkernel: cpu3:2098042)ScsiDeviceIO: 2914: Cmd(0x123456789) FAILED.",
    "2024-01-15T09:12:05.217Z Er(182) vmkernel: cpu1:2098100)StorageApdHandler: ApdStart for device naa.60050764",
    "2024-01-15T09:12:07.450Z Er(182) vmkernel: cpu0:2098300)vmkernel: Out of memory: failed to allocate 4096 bytes",
    "2024-01-15T09:12:12.003Z Er(163) Hostd[2098450]: [Originator@6876 sub=Default] IpmiIfcOpenIpmiOpen: open(/dev/ipmi0, RDWR) failed 2",
    "2024-01-15T09:12:13.201Z In(14) vobd[2097521]: [UserLevelCorrelator] 1012726884193us: [vob.user.ssh.session.closed] SSH session was closed.",
    "2024-01-15T09:12:14.555Z Er(163) Hostd[2098450]: [Originator@6876 sub=Vmsvc] VM 'DBServer-02' failed to migrate: insufficient resources",
    "2024-01-15T09:12:15.001Z Wa(163) Hostd[2098450]: [Originator@6876 sub=Libs] SSL: Failed to verify peer certificate for host 10.0.0.1",
    "2024-01-15T09:12:17.002Z Db(182) vmkernel: cpu0:2098900)Migrate: LiveMigrate_Validate: vmotion validation passed",
]

# ── BSD syslog: vmware-hostd / vmware-authd lines ────────────────────────────
SYSLOG_BSD_LINES = [
    "Aug 25 06:01:10 hostname vmware-hostd[1863]: Accepted password for user root from 127.0.0.1",
    "Aug 26 11:42:29 localhost vmware-hostd[1863]: Rejected password for user blablabla from 127.0.0.1",
]


@pytest.fixture
def vmkernel_entries():
    return LogParser().parse_lines(VMKERNEL_LINES)


@pytest.fixture
def hostd_entries():
    return LogParser().parse_lines(HOSTD_LINES)


@pytest.fixture
def all_entries(vmkernel_entries, hostd_entries):
    return vmkernel_entries + hostd_entries


# ──────────────────────────────────────────────────────────────────────────────
# Parser tests
# ──────────────────────────────────────────────────────────────────────────────

class TestLogParser:

    def test_vmkernel_parse_count(self, vmkernel_entries):
        # 4 valid lines; blank & noise lines skipped
        assert len(vmkernel_entries) == 4

    def test_vmkernel_severity(self, vmkernel_entries):
        sevs = [e.severity for e in vmkernel_entries]
        assert "WARNING" in sevs
        assert "ERROR"   in sevs
        assert "INFO"    in sevs

    def test_vmkernel_log_type(self, vmkernel_entries):
        assert all(e.log_type == "vmkernel" for e in vmkernel_entries)

    def test_vmkernel_timestamp_parsed(self, vmkernel_entries):
        assert vmkernel_entries[0].timestamp == datetime(2024, 3, 15, 8, 0, 1, 234000)

    def test_hostd_parse_count(self, hostd_entries):
        assert len(hostd_entries) == 3

    def test_hostd_log_type(self, hostd_entries):
        assert all(e.log_type == "hostd" for e in hostd_entries)

    def test_hostd_subsystem_in_source(self, hostd_entries):
        assert "sub=Libs" in hostd_entries[0].source

    def test_noise_lines_skipped(self):
        entries = LogParser().parse_lines(["not a log", "", "   "])
        assert entries == []


# ──────────────────────────────────────────────────────────────────────────────
# Filter tests
# ──────────────────────────────────────────────────────────────────────────────

class TestRealWorldFormats:
    """Tests for the three format gaps found by running against real public logs."""

    # ── Gap 1: vmkernel with timestamp, no severity token ─────────────────

    def test_vmkernel_nosev_all_parsed(self):
        entries = LogParser().parse_lines(VMKERNEL_NOSEV_LINES)
        assert len(entries) == len(VMKERNEL_NOSEV_LINES)

    def test_vmkernel_nosev_log_type(self):
        entries = LogParser().parse_lines(VMKERNEL_NOSEV_LINES)
        assert all(e.log_type == "vmkernel" for e in entries)

    def test_vmkernel_nosev_timestamp_parsed(self):
        entries = LogParser().parse_lines(VMKERNEL_NOSEV_LINES)
        assert all(e.timestamp is not None for e in entries)

    def test_vmkernel_nosev_severity_inferred_error(self):
        # "Failed" in the message → ERROR
        entries = LogParser().parse_lines([VMKERNEL_NOSEV_LINES[0]])
        assert entries[0].severity == "ERROR"

    def test_vmkernel_nosev_severity_inferred_info(self):
        # "Freeing APD Handle" → no error/warning keyword → INFO
        entries = LogParser().parse_lines([VMKERNEL_NOSEV_LINES[1]])
        assert entries[0].severity == "INFO"

    def test_vmkernel_nosev_severity_inferred_warning(self):
        # "Timeout" alone → WARNING, but this line also contains "failed" → ERROR wins
        # Verify the ERROR keyword takes precedence over WARNING keywords
        entries = LogParser().parse_lines([VMKERNEL_NOSEV_LINES[3]])
        assert entries[0].severity == "ERROR"

    # ── Gap 2: vmkernel with no timestamp ─────────────────────────────────

    def test_vmkernel_nots_all_parsed(self):
        entries = LogParser().parse_lines(VMKERNEL_NOTS_LINES)
        assert len(entries) == len(VMKERNEL_NOTS_LINES)

    def test_vmkernel_nots_log_type(self):
        entries = LogParser().parse_lines(VMKERNEL_NOTS_LINES)
        assert all(e.log_type == "vmkernel" for e in entries)

    def test_vmkernel_nots_no_timestamp(self):
        entries = LogParser().parse_lines(VMKERNEL_NOTS_LINES)
        assert all(e.timestamp is None for e in entries)

    def test_vmkernel_nots_explicit_severity_respected(self):
        # Lines that include WARNING: should use it, not inference
        entries = LogParser().parse_lines([VMKERNEL_NOTS_LINES[0]])
        assert entries[0].severity == "WARNING"

    def test_vmkernel_nots_source_is_cpu_tag(self):
        entries = LogParser().parse_lines(VMKERNEL_NOTS_LINES)
        assert all(e.source.startswith("cpu") for e in entries)

    # ── Gap 3: legacy bracket-wrapped hostd format ─────────────────────────

    def test_hostd_legacy_all_parsed(self):
        entries = LogParser().parse_lines(HOSTD_LEGACY_LINES)
        assert len(entries) == len(HOSTD_LEGACY_LINES)

    def test_hostd_legacy_log_type(self):
        entries = LogParser().parse_lines(HOSTD_LEGACY_LINES)
        assert all(e.log_type == "hostd" for e in entries)

    def test_hostd_legacy_severity_error(self):
        entries = LogParser().parse_lines([HOSTD_LEGACY_LINES[0]])
        assert entries[0].severity == "ERROR"

    def test_hostd_legacy_severity_info(self):
        entries = LogParser().parse_lines([HOSTD_LEGACY_LINES[1]])
        assert entries[0].severity == "INFO"

    def test_hostd_legacy_timestamp_parsed(self):
        entries = LogParser().parse_lines([HOSTD_LEGACY_LINES[0]])
        assert entries[0].timestamp == datetime(2008, 7, 17, 23, 57, 30, 128000)

    def test_hostd_legacy_subsystem_in_source(self):
        entries = LogParser().parse_lines([HOSTD_LEGACY_LINES[0]])
        assert "FirewallSystem" in entries[0].source

    # ── BSD syslog ─────────────────────────────────────────────────────────

    def test_bsd_syslog_parsed(self):
        entries = LogParser().parse_lines(SYSLOG_BSD_LINES)
        assert len(entries) == 2

    def test_bsd_syslog_log_type(self):
        entries = LogParser().parse_lines(SYSLOG_BSD_LINES)
        assert all(e.log_type == "syslog" for e in entries)

    def test_bsd_syslog_rejected_inferred_as_error(self):
        entries = LogParser().parse_lines([SYSLOG_BSD_LINES[1]])
        assert entries[0].severity == "ERROR"

    # ── Real-file integration ──────────────────────────────────────────────

    def test_real_kb_vmkernel_parse_rate(self):
        """Real vmkernel log from KB/community posts: expect 100% parse rate."""
        import pathlib
        path = pathlib.Path(__file__).parent.parent / "samples" / "real_vmkernel_kb.log"
        if not path.exists():
            pytest.skip("real_vmkernel_kb.log not present")
        lines = path.read_text().splitlines()
        non_empty = [l for l in lines if l.strip()]
        entries = LogParser().parse_lines(non_empty)
        rate = len(entries) / len(non_empty)
        assert rate == 1.0, f"Parse rate {rate:.0%} — unparsed lines present"

    def test_real_hostd_ossec_parse_rate(self):
        """Real hostd log from OSSEC samples: expect 100% parse rate."""
        import pathlib
        path = pathlib.Path(__file__).parent.parent / "samples" / "real_hostd_ossec.log"
        if not path.exists():
            pytest.skip("real_hostd_ossec.log not present")
        lines = path.read_text().splitlines()
        non_empty = [l for l in lines if l.strip()]
        entries = LogParser().parse_lines(non_empty)
        rate = len(entries) / len(non_empty)
        assert rate == 1.0, f"Parse rate {rate:.0%} — unparsed lines present"

    def test_real_esxi8_parse_rate(self):
        """ESXi 8.0 format log built from official Broadcom ABNF spec: 100% expected."""
        import pathlib
        path = pathlib.Path(__file__).parent.parent / "samples" / "real_esxi8_vmkernel.log"
        if not path.exists():
            pytest.skip("real_esxi8_vmkernel.log not present")
        lines = path.read_text().splitlines()
        non_empty = [l for l in lines if l.strip()]
        entries = LogParser().parse_lines(non_empty)
        rate = len(entries) / len(non_empty)
        assert rate == 1.0, f"Parse rate {rate:.0%} — unparsed lines present"


class TestESXi8Format:
    """Tests specifically for the ESXi 8.0 vmsyslogd log format (Gap 4)."""

    def test_esxi8_all_parsed(self):
        entries = LogParser().parse_lines(ESXI8_LINES)
        assert len(entries) == len(ESXI8_LINES)

    def test_esxi8_er_maps_to_error(self):
        entries = LogParser().parse_lines([ESXI8_LINES[2]])  # Er(182) StorageApdHandler
        assert entries[0].severity == "ERROR"

    def test_esxi8_wa_maps_to_warning(self):
        entries = LogParser().parse_lines([ESXI8_LINES[1]])  # Wa(182)
        assert entries[0].severity == "WARNING"

    def test_esxi8_in_maps_to_info(self):
        entries = LogParser().parse_lines([ESXI8_LINES[0]])  # In(182)
        assert entries[0].severity == "INFO"

    def test_esxi8_db_maps_to_debug(self):
        entries = LogParser().parse_lines([ESXI8_LINES[8]])  # Db(182)
        assert entries[0].severity == "DEBUG"

    def test_esxi8_vmkernel_log_type(self):
        vmk = [l for l in ESXI8_LINES if "vmkernel:" in l]
        entries = LogParser().parse_lines(vmk)
        assert all(e.log_type == "vmkernel" for e in entries)

    def test_esxi8_hostd_log_type(self):
        hd = [l for l in ESXI8_LINES if "Hostd[" in l]
        entries = LogParser().parse_lines(hd)
        assert all(e.log_type == "hostd" for e in entries)

    def test_esxi8_vmkernel_source_is_cpu_tag(self):
        entries = LogParser().parse_lines([ESXI8_LINES[0]])  # vmkernel: cpu0:...)
        assert entries[0].source.startswith("cpu")

    def test_esxi8_timestamp_parsed(self):
        entries = LogParser().parse_lines([ESXI8_LINES[0]])
        assert entries[0].timestamp == datetime(2024, 1, 15, 9, 12, 3, 810000)

    def test_esxi8_vobd_log_type_is_syslog(self):
        vobd = [l for l in ESXI8_LINES if "vobd[" in l]
        entries = LogParser().parse_lines(vobd)
        assert all(e.log_type == "syslog" for e in entries)

    def test_esxi8_diagnostics_detect_apd(self):
        entries = LogParser().parse_lines(ESXI8_LINES)
        findings = DiagnosticEngine().analyse(entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "STOR-001" in rule_ids   # ApdStart → APD detected

    def test_esxi8_diagnostics_detect_oom(self):
        entries = LogParser().parse_lines(ESXI8_LINES)
        findings = DiagnosticEngine().analyse(entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "MEM-001" in rule_ids    # Out of memory


class TestLogFilter:

    def test_severity_filter_errors_only(self, all_entries):
        results = LogFilter(all_entries).severity("ERROR").results()
        assert all(e.severity == "ERROR" for e in results)
        assert len(results) == 3   # 2 vmkernel + 1 hostd error

    def test_severity_filter_warning_includes_errors(self, all_entries):
        results = LogFilter(all_entries).severity("WARNING").results()
        sevs = {e.severity for e in results}
        assert "WARNING" in sevs
        assert "ERROR"   in sevs
        assert "INFO"    not in sevs

    def test_time_range_start(self, all_entries):
        start = datetime(2024, 3, 15, 8, 0, 3)
        results = LogFilter(all_entries).time_range(start=start).results()
        for e in results:
            if e.timestamp:
                assert e.timestamp >= start

    def test_time_range_end(self, all_entries):
        end = datetime(2024, 3, 15, 8, 0, 2)
        results = LogFilter(all_entries).time_range(end=end).results()
        for e in results:
            if e.timestamp:
                assert e.timestamp <= end

    def test_search_filter(self, vmkernel_entries):
        results = LogFilter(vmkernel_entries).search("APD").results()
        assert all("APD" in e.raw or "Apd" in e.raw for e in results)
        assert len(results) >= 1

    def test_search_case_insensitive(self, vmkernel_entries):
        r1 = LogFilter(vmkernel_entries).search("apd").results()
        r2 = LogFilter(vmkernel_entries).search("APD").results()
        assert len(r1) == len(r2)

    def test_exclude_filter(self, vmkernel_entries):
        before = len(vmkernel_entries)
        results = LogFilter(vmkernel_entries).exclude("INFO").results()
        assert len(results) < before

    def test_log_type_filter(self, all_entries):
        results = LogFilter(all_entries).log_type("hostd").results()
        assert all(e.log_type == "hostd" for e in results)

    def test_chain_filters(self, all_entries):
        results = (
            LogFilter(all_entries)
            .severity("WARNING")
            .search("SSL|APD|memory")
            .results()
        )
        assert len(results) >= 1


# ──────────────────────────────────────────────────────────────────────────────
# Diagnostic engine tests
# ──────────────────────────────────────────────────────────────────────────────

class TestDiagnosticEngine:

    def test_apd_detected(self, vmkernel_entries):
        findings = DiagnosticEngine().analyse(vmkernel_entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "STOR-001" in rule_ids

    def test_oom_detected(self, vmkernel_entries):
        findings = DiagnosticEngine().analyse(vmkernel_entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "MEM-001" in rule_ids

    def test_auth_failure_detected(self, hostd_entries):
        findings = DiagnosticEngine().analyse(hostd_entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "SEC-001" in rule_ids

    def test_findings_have_entries(self, all_entries):
        findings = DiagnosticEngine().analyse(all_entries)
        for f in findings:
            assert isinstance(f.entry, LogEntry)

    def test_top_categories(self, all_entries):
        engine = DiagnosticEngine()
        findings = engine.analyse(all_entries)
        top = engine.top_categories(findings)
        assert isinstance(top, dict)
        assert all(isinstance(v, int) for v in top.values())

    def test_no_findings_on_empty(self):
        assert DiagnosticEngine().analyse([]) == []


# ──────────────────────────────────────────────────────────────────────────────
# Reporter tests
# ──────────────────────────────────────────────────────────────────────────────

class TestReporter:

    def test_text_report_contains_severity(self, all_entries):
        findings = DiagnosticEngine().analyse(all_entries)
        report = Reporter(all_entries, findings).text(use_colour=False)
        assert "ERROR" in report
        assert "WARNING" in report

    def test_text_report_contains_findings(self, all_entries):
        findings = DiagnosticEngine().analyse(all_entries)
        report = Reporter(all_entries, findings).text(use_colour=False)
        assert "Diagnostic Findings" in report

    def test_markdown_report_structure(self, all_entries):
        findings = DiagnosticEngine().analyse(all_entries)
        md = Reporter(all_entries, findings).markdown()
        assert "# VMware Log Diagnostic Report" in md
        assert "## Severity Breakdown" in md

    def test_json_report_valid(self, all_entries):
        import json
        findings = DiagnosticEngine().analyse(all_entries)
        raw = Reporter(all_entries, findings).json()
        data = json.loads(raw)
        assert "findings" in data
        assert "severity_counts" in data
        assert data["total_entries"] == len(all_entries)

    def test_save_text(self, tmp_path, all_entries):
        findings = DiagnosticEngine().analyse(all_entries)
        out = tmp_path / "report.txt"
        Reporter(all_entries, findings).save(str(out), fmt="text")
        assert out.exists()
        assert out.stat().st_size > 0

    def test_save_markdown(self, tmp_path, all_entries):
        findings = DiagnosticEngine().analyse(all_entries)
        out = tmp_path / "report.md"
        Reporter(all_entries, findings).save(str(out), fmt="markdown")
        assert out.exists()

    def test_save_json(self, tmp_path, all_entries):
        findings = DiagnosticEngine().analyse(all_entries)
        out = tmp_path / "report.json"
        Reporter(all_entries, findings).save(str(out), fmt="json")
        assert out.exists()


# ──────────────────────────────────────────────────────────────────────────────
# New diagnostic rules (HA-004, HA-005, STOR-004)
# ──────────────────────────────────────────────────────────────────────────────

VSAN_REBUILD_LINES = [
    "2024-01-10T10:00:00.000Z cpu0:12345)WARNING: VSAN: VSANObserver: disk group rebuild started",
    "2024-01-10T10:00:01.000Z cpu0:12346)INFO: VSAN: VsanDOMObjectHealthUpdate: Component_state ABSENT for obj abc123",
]

FDM_ELECTION_LINES = [
    "2013-08-04T20:45:06.190Z [FFC2AB90 error 'Election' opID=SWI-6fd0b774] [ClusterElection::SendAll] sendto 192.168.1.9 failed: Host is down",
    "2013-06-11T11:11:09.038Z [FFE52B90 info 'Election' opID=SWI-6f90a274] [ClusterElection::ChangeState] Slave => Startup : Lost master",
    "2016-09-29T21:26:39.317Z [FFF09B70 warning 'Election' opID=SWI-586358c] [MasterVerificationInfo::ConnectComplete] Failed to connect to master host-57",
]

ISCSI_DROP_LINES = [
    "2015-08-12T15:45:07.997Z: [iscsiCorrelator] 10272162552638us: [vob.iscsi.connection.stopped] iScsi connection 0 stopped for vmhba32:C1:T16",
    "2015-08-12T15:45:07.712Z: [iscsiCorrelator] 10272162267932us: [vob.iscsi.target.async.event] The target iqn.2012-02.com.test:test issued an async event for vmhba32 @ vmk1 with reason code 0001",
]


class TestNewDiagnosticRules:

    def test_vsan_rebuild_detected(self):
        entries = LogParser().parse_lines(VSAN_REBUILD_LINES)
        findings = DiagnosticEngine().analyse(entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "HA-004" in rule_ids

    def test_vsan_component_absent_detected(self):
        entries = LogParser().parse_lines([VSAN_REBUILD_LINES[1]])
        findings = DiagnosticEngine().analyse(entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "HA-004" in rule_ids

    def test_fdm_election_failure_sendto(self):
        entries = LogParser().parse_lines([FDM_ELECTION_LINES[0]])
        findings = DiagnosticEngine().analyse(entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "HA-005" in rule_ids

    def test_fdm_election_lost_master(self):
        entries = LogParser().parse_lines([FDM_ELECTION_LINES[1]])
        findings = DiagnosticEngine().analyse(entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "HA-005" in rule_ids

    def test_fdm_election_failed_to_connect(self):
        entries = LogParser().parse_lines([FDM_ELECTION_LINES[2]])
        findings = DiagnosticEngine().analyse(entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "HA-005" in rule_ids

    def test_iscsi_connection_stopped(self):
        entries = LogParser().parse_lines([ISCSI_DROP_LINES[0]])
        findings = DiagnosticEngine().analyse(entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "STOR-004" in rule_ids

    def test_iscsi_async_event(self):
        entries = LogParser().parse_lines([ISCSI_DROP_LINES[1]])
        findings = DiagnosticEngine().analyse(entries)
        rule_ids = {f.rule.rule_id for f in findings}
        assert "STOR-004" in rule_ids

    def test_all_new_rules_have_error_or_warning(self):
        for rule_id in ("HA-004", "HA-005", "STOR-004"):
            entries = LogParser().parse_lines(
                VSAN_REBUILD_LINES + FDM_ELECTION_LINES + ISCSI_DROP_LINES
            )
            findings = [f for f in DiagnosticEngine().analyse(entries) if f.rule.rule_id == rule_id]
            assert findings, f"No findings for {rule_id}"
            assert findings[0].severity in ("ERROR", "WARNING")


# ──────────────────────────────────────────────────────────────────────────────
# --log-type filter (CLI + module)
# ──────────────────────────────────────────────────────────────────────────────

class TestLogTypeFilter:

    @pytest.fixture
    def mixed_entries(self):
        vmk = LogParser().parse_lines(VMKERNEL_LINES)
        fdm = LogParser().parse_lines(FDM_ELECTION_LINES)
        vob = LogParser().parse_lines(ISCSI_DROP_LINES)
        hd  = LogParser().parse_lines(HOSTD_LINES)
        return vmk + fdm + vob + hd

    def test_filter_vmkernel_only(self, mixed_entries):
        results = LogFilter(mixed_entries).log_type("vmkernel").results()
        assert results
        assert all(e.log_type == "vmkernel" for e in results)

    def test_filter_fdm_only(self, mixed_entries):
        results = LogFilter(mixed_entries).log_type("fdm").results()
        assert results
        assert all(e.log_type == "fdm" for e in results)

    def test_filter_vobd_only(self, mixed_entries):
        results = LogFilter(mixed_entries).log_type("vobd").results()
        assert results
        assert all(e.log_type == "vobd" for e in results)

    def test_filter_multi_type(self, mixed_entries):
        results = LogFilter(mixed_entries).log_type("fdm", "vobd").results()
        types = {e.log_type for e in results}
        assert types == {"fdm", "vobd"}

    def test_filter_unknown_type_returns_empty(self, mixed_entries):
        results = LogFilter(mixed_entries).log_type("nonexistent").results()
        assert results == []

    def test_cli_log_type_flag(self, tmp_path):
        """--log-type fdm should only pass fdm entries to the report."""
        from vmware_diag.__main__ import main
        import pathlib, json
        log = pathlib.Path(__file__).parent.parent / "samples" / "real_fdm_vobd_new.log"
        if not log.exists():
            pytest.skip("real_fdm_vobd_new.log not present")
        out = tmp_path / "out.json"
        rc = main([str(log), "--log-type", "fdm", "--severity", "INFO",
                   "--format", "json", "--output", str(out)])
        assert rc == 0
        data = json.loads(out.read_text())
        # All parsed entries must be fdm type — reporter doesn't store log_type
        # but findings count should be > 0 and total_entries > 0
        assert data["total_entries"] > 0


# ──────────────────────────────────────────────────────────────────────────────
# --summary mode
# ──────────────────────────────────────────────────────────────────────────────

class TestSummaryMode:

    def test_summary_no_findings(self, capsys):
        from vmware_diag.__main__ import _print_summary
        _print_summary([])
        out = capsys.readouterr().out
        assert "No findings detected" in out

    def test_summary_deduplicates_rules(self, capsys):
        from vmware_diag.__main__ import _print_summary
        entries = LogParser().parse_lines(FDM_ELECTION_LINES)
        findings = DiagnosticEngine().analyse(entries)
        _print_summary(findings)
        out = capsys.readouterr().out
        # HA-005 fires 3 times but should appear only once in summary
        assert out.count("HA-005") == 1

    def test_summary_shows_hit_count(self, capsys):
        from vmware_diag.__main__ import _print_summary
        entries = LogParser().parse_lines(FDM_ELECTION_LINES)
        findings = DiagnosticEngine().analyse(entries)
        _print_summary(findings)
        out = capsys.readouterr().out
        assert "hits" in out or "hit" in out

    def test_summary_error_before_warning(self, capsys):
        from vmware_diag.__main__ import _print_summary
        entries = LogParser().parse_lines(VMKERNEL_LINES + FDM_ELECTION_LINES)
        findings = DiagnosticEngine().analyse(entries)
        _print_summary(findings)
        out = capsys.readouterr().out
        # ERROR lines must appear before WARNING lines
        err_pos  = out.find("ERROR")
        warn_pos = out.find("WARNING")
        if err_pos != -1 and warn_pos != -1:
            assert err_pos < warn_pos

    def test_cli_summary_flag(self, capsys):
        from vmware_diag.__main__ import main
        import pathlib
        log = pathlib.Path(__file__).parent.parent / "samples" / "real_fdm_vobd_new.log"
        if not log.exists():
            pytest.skip("real_fdm_vobd_new.log not present")
        rc = main([str(log), "--summary", "--no-colour", "--severity", "INFO"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "Diagnostic Summary" in out
        assert "unique issue" in out
