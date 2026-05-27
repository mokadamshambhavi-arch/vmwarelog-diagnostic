"""
vmware_diag/diagnostics.py
──────────────────────────
Rule-based diagnostic engine for VMware ESXi logs.

Each DiagnosticRule matches log entries against a regex pattern and assigns
a category, severity level, and human-readable recommendation.

Usage:
    from vmware_diag.diagnostics import DiagnosticEngine
    engine = DiagnosticEngine()
    findings = engine.analyse(entries)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from .parser import LogEntry


# ──────────────────────────────────────────────────────────────────────────────
# Rule & Finding data model
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class DiagnosticRule:
    rule_id: str
    category: str          # STORAGE | NETWORK | MEMORY | COMPUTE | SECURITY | HA
    pattern: re.Pattern
    title: str
    recommendation: str
    severity: str = "WARNING"   # ERROR | WARNING | INFO


@dataclass
class Finding:
    rule: DiagnosticRule
    entry: LogEntry
    context: str = ""      # snippet of the matching line

    @property
    def category(self) -> str:
        return self.rule.category

    @property
    def severity(self) -> str:
        return self.rule.severity

    @property
    def title(self) -> str:
        return self.rule.title

    @property
    def recommendation(self) -> str:
        return self.rule.recommendation


# ──────────────────────────────────────────────────────────────────────────────
# Built-in rule library
# ──────────────────────────────────────────────────────────────────────────────

_RULES: list[DiagnosticRule] = [

    # ── STORAGE ─────────────────────────────────────────────────────────────
    DiagnosticRule(
        rule_id="STOR-001",
        category="STORAGE",
        pattern=re.compile(r"APD|All Paths Down", re.IGNORECASE),
        title="All Paths Down (APD) detected",
        recommendation=(
            "APD indicates all storage paths to a device are lost. "
            "Check HBA connectivity, SAN fabric zoning, and storage array health. "
            "Consider enabling APD recovery in vSphere HA settings."
        ),
        severity="ERROR",
    ),
    DiagnosticRule(
        rule_id="STOR-002",
        category="STORAGE",
        pattern=re.compile(r"(SCSI|StorageApdHandler|NMP).*(FAILED|Failed|fail)", re.IGNORECASE),
        title="SCSI / NMP path failure",
        recommendation=(
            "I/O errors on storage paths can cause VM instability. "
            "Run esxcli storage core path list to check path states. "
            "Verify multipathing policy (RR or MRU) and rescan storage adapters."
        ),
        severity="ERROR",
    ),
    DiagnosticRule(
        rule_id="STOR-003",
        category="STORAGE",
        pattern=re.compile(r"VMFS.*degraded|datastore.*inaccessible", re.IGNORECASE),
        title="VMFS volume degraded or datastore inaccessible",
        recommendation=(
            "VMFS degradation can lead to data loss. Immediately check underlying "
            "storage device health. Use esxcli storage vmfs extent list and "
            "review storage vendor logs."
        ),
        severity="ERROR",
    ),

    # ── MEMORY ──────────────────────────────────────────────────────────────
    DiagnosticRule(
        rule_id="MEM-001",
        category="MEMORY",
        pattern=re.compile(r"out of memory|ran out of memory|failed to allocate", re.IGNORECASE),
        title="Host out-of-memory condition",
        recommendation=(
            "Memory exhaustion can destabilise the hypervisor. "
            "Reduce VM memory reservations, enable memory ballooning/swapping, "
            "or migrate VMs to a host with more free RAM."
        ),
        severity="ERROR",
    ),
    DiagnosticRule(
        rule_id="MEM-002",
        category="MEMORY",
        pattern=re.compile(r"Heap.*ran out|heap.*limited", re.IGNORECASE),
        title="Kernel heap exhaustion",
        recommendation=(
            "Heap exhaustion in a kernel module often points to a driver or "
            "plugin bug. Check for outdated drivers/VIBs and review VMware KB "
            "articles for the named heap."
        ),
        severity="ERROR",
    ),
    DiagnosticRule(
        rule_id="MEM-003",
        category="MEMORY",
        pattern=re.compile(r"balloon driver not loaded|memory balloon", re.IGNORECASE),
        title="Memory balloon driver missing",
        recommendation=(
            "VMware Tools memory balloon driver is not loaded in the guest. "
            "Install/update VMware Tools so the host can reclaim idle guest memory."
        ),
        severity="WARNING",
    ),

    # ── COMPUTE ─────────────────────────────────────────────────────────────
    DiagnosticRule(
        rule_id="CPU-001",
        category="COMPUTE",
        pattern=re.compile(r"overcommit ratio.+exceeds|cpuSched.*threshold", re.IGNORECASE),
        title="CPU overcommit threshold exceeded",
        recommendation=(
            "High vCPU overcommit causes CPU ready time and VM performance "
            "degradation. Consider reducing vCPU counts, migrating VMs, or "
            "adding hosts to the cluster."
        ),
        severity="WARNING",
    ),
    DiagnosticRule(
        rule_id="CPU-002",
        category="COMPUTE",
        pattern=re.compile(r"NMI received|hardware failure.*CPU|NMI IPI|ALERT.*NMI", re.IGNORECASE),
        title="Non-Maskable Interrupt (NMI) / hardware fault",
        recommendation=(
            "NMI events typically indicate hardware errors (ECC memory, CPU fault). "
            "Review IPMI/iDRAC/iLO hardware logs immediately and consider "
            "evacuating the host for hardware diagnostics."
        ),
        severity="ERROR",
    ),
    DiagnosticRule(
        rule_id="CPU-003",
        category="COMPUTE",
        pattern=re.compile(r"Panic.*CPU|Panic from another|PSOD|purple.*screen|heartbeat.*locked up|didn.t have a heartbeat", re.IGNORECASE),
        title="Host panic / PSOD (Purple Screen of Death)",
        recommendation=(
            "A kernel panic indicates a critical host failure. Collect the full "
            "vmkernel.log and vm-support bundle immediately. Check for NIC driver "
            "issues, hardware faults, or resource exhaustion. Review VMware KB for "
            "the specific panic string."
        ),
        severity="ERROR",
    ),

    # ── NETWORK ─────────────────────────────────────────────────────────────
    DiagnosticRule(
        rule_id="NET-001",
        category="NETWORK",
        pattern=re.compile(r"vmnic\d+.*link state.*down|link.*down.*vmnic", re.IGNORECASE),
        title="Physical NIC link down",
        recommendation=(
            "A physical uplink has gone down. Check the cable, switch port, and "
            "NIC health. If using NIC teaming, verify failover triggered correctly."
        ),
        severity="ERROR",
    ),
    DiagnosticRule(
        rule_id="NET-002",
        category="NETWORK",
        pattern=re.compile(r"SSL.*Failed|certificate.*fail", re.IGNORECASE),
        title="SSL/TLS certificate error",
        recommendation=(
            "SSL validation failures can block management connectivity. "
            "Verify certificates are not expired and trust chains are correct. "
            "Check NTP sync — clock skew is a common cause."
        ),
        severity="WARNING",
    ),
    DiagnosticRule(
        rule_id="NET-003",
        category="NETWORK",
        pattern=re.compile(r"vmnic\d+.*stuck.*resetting|queue.*stuck.*vmnic|Watchdog process reset", re.IGNORECASE),
        title="NIC queue stuck / watchdog reset",
        recommendation=(
            "A NIC queue has become unresponsive and been reset by the driver watchdog. "
            "This can cause packet loss and VM connectivity drops. Update NIC firmware "
            "and drivers, and check for known issues with the NIC model."
        ),
        severity="WARNING",
    ),

    # ── SECURITY ────────────────────────────────────────────────────────────
    DiagnosticRule(
        rule_id="SEC-001",
        category="SECURITY",
        pattern=re.compile(r"InvalidLogin|authentication failed|login.*fail", re.IGNORECASE),
        title="Authentication failure",
        recommendation=(
            "Repeated login failures may indicate a misconfigured service account "
            "or a brute-force attempt. Review source IPs and audit ESXi lockdown mode."
        ),
        severity="WARNING",
    ),
    DiagnosticRule(
        rule_id="SEC-002",
        category="SECURITY",
        pattern=re.compile(r"Ticket.*fail|token expired", re.IGNORECASE),
        title="Session ticket / token expiry",
        recommendation=(
            "Expired session tokens cause disconnections between vCenter and hosts. "
            "Verify NTP is synchronised across all nodes; clock drift > 5 min "
            "will invalidate tickets."
        ),
        severity="WARNING",
    ),

    # ── HA / vMotion ────────────────────────────────────────────────────────
    DiagnosticRule(
        rule_id="HA-001",
        category="HA",
        pattern=re.compile(r"migrate.*insufficient resources|migration.*fail", re.IGNORECASE),
        title="vMotion / migration failure",
        recommendation=(
            "VM migration failed due to resource constraints. Check CPU/memory "
            "admission control on the target host and ensure cluster DRS rules "
            "are not in conflict."
        ),
        severity="ERROR",
    ),
    DiagnosticRule(
        rule_id="HA-002",
        category="HA",
        pattern=re.compile(r"VSAN.*degraded|vsan.*object.*degraded", re.IGNORECASE),
        title="vSAN object degraded",
        recommendation=(
            "A vSAN object is no longer meeting its storage policy. Check vSAN "
            "health in the vSphere Client and review disk/host failures."
        ),
        severity="ERROR",
    ),
    DiagnosticRule(
        rule_id="HA-003",
        category="HA",
        pattern=re.compile(r"lost connection.*VM|connection timed out", re.IGNORECASE),
        title="Lost connection to VM",
        recommendation=(
            "Host lost communication with a running VM. This can precede a VM "
            "crash or HA restart. Check VM console and host vmx process health."
        ),
        severity="ERROR",
    ),
    DiagnosticRule(
        rule_id="HA-004",
        category="HA",
        pattern=re.compile(
            r"vsan.*rebuild|VSANObserver.*rebuild|disk group rebuild|"
            r"vsan.*resyncing|Component_state.*ABSENT|vsan.*witness.*unreachable",
            re.IGNORECASE,
        ),
        title="vSAN rebuild / resync in progress",
        recommendation=(
            "vSAN is rebuilding data after a disk or host failure. Avoid further "
            "host or disk removals until the rebuild completes — check progress in "
            "vSphere Client > vSAN > Resyncing Objects. Verify adequate slack space "
            "(>30%) to sustain the rebuild."
        ),
        severity="WARNING",
    ),
    DiagnosticRule(
        rule_id="HA-005",
        category="HA",
        pattern=re.compile(
            r"ClusterElection.*ChangeState.*Lost master|"
            r"MasterVerificationInfo.*ConnectComplete.*Failed|"
            r"ClusterElection.*UpdateInvalidMasterCountMap|"
            r"sendto.*Host is down|"
            r"Cannot find.*HA master|"
            r"fdm.*master.*fail|lost master",
            re.IGNORECASE,
        ),
        title="vSphere HA master election failure",
        recommendation=(
            "The HA Fault Domain Manager cannot elect or reach a master host. "
            "Check network connectivity between cluster hosts (management network), "
            "verify HA agent status with 'service fdm status', and review fdm.log "
            "for the election subsystem. Reconfiguring HA on the cluster often clears "
            "a stuck election."
        ),
        severity="ERROR",
    ),
    DiagnosticRule(
        rule_id="STOR-004",
        category="STORAGE",
        pattern=re.compile(
            r"vob\.iscsi\.connection\.stopped|"
            r"iScsi connection.*stopped|"
            r"vob\.iscsi\.target\.async\.event|"
            r"iscsi.*async event|"
            r"vmhba\d+.*C\d+.*T\d+.*stopped",
            re.IGNORECASE,
        ),
        title="iSCSI connection dropped",
        recommendation=(
            "An iSCSI target connection was lost. Check network path between the "
            "host and iSCSI array (jumbo frames, MTU, switch port errors). Verify "
            "the iSCSI target is healthy and not issuing async logout events. "
            "Run 'esxcli iscsi session list' to check active sessions."
        ),
        severity="ERROR",
    ),
]


# ──────────────────────────────────────────────────────────────────────────────
# Engine
# ──────────────────────────────────────────────────────────────────────────────

class DiagnosticEngine:
    """
    Apply diagnostic rules to a list of LogEntry objects.

    Example
    -------
    engine = DiagnosticEngine()
    findings = engine.analyse(entries)
    for f in findings:
        print(f.rule.rule_id, f.title, f.entry.timestamp)
    """

    def __init__(self, rules: Optional[list[DiagnosticRule]] = None):
        self.rules = rules if rules is not None else _RULES

    def analyse(self, entries: list[LogEntry]) -> list[Finding]:
        """Return all findings across entries, preserving log order."""
        findings: list[Finding] = []
        for entry in entries:
            for rule in self.rules:
                if rule.pattern.search(entry.raw):
                    snippet = entry.message[:120] + ("…" if len(entry.message) > 120 else "")
                    findings.append(Finding(rule=rule, entry=entry, context=snippet))
                    break  # one finding per entry — first matching rule wins
        return findings

    def top_categories(self, findings: list[Finding]) -> dict[str, int]:
        """Return {category: count} sorted by frequency."""
        from collections import Counter
        return dict(Counter(f.category for f in findings).most_common())
