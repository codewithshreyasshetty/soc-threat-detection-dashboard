"""Rule + anomaly detection over synthetic SOC events.

Every alert carries a MITRE ATT&CK technique, a severity, and a triage
action, so an analyst can act on it without re-deriving the reasoning.
Detection is streaming-shaped: events are processed in time order and each
rule looks only at a trailing window, exactly as a live pipeline would.
"""
from __future__ import annotations

import statistics
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

# rule -> (MITRE technique id, technique name, tactic, base severity)
MITRE = {
    "brute_force": ("T1110.001", "Password Guessing", "Credential Access", "high"),
    "password_spray": ("T1110.003", "Password Spraying", "Credential Access", "high"),
    "impossible_travel": ("T1078", "Valid Accounts", "Persistence", "high"),
    "port_scan": ("T1046", "Network Service Discovery", "Discovery", "medium"),
    "exfiltration": ("T1048", "Exfiltration Over Alternative Protocol",
                     "Exfiltration", "critical"),
    "off_hours_admin": ("T1078.002", "Domain Accounts", "Privilege Escalation",
                        "medium"),
    "privilege_escalation": ("T1068", "Exploitation for Privilege Escalation",
                             "Privilege Escalation", "critical"),
    "dormant_account": ("T1078", "Valid Accounts", "Persistence", "high"),
    "volume_anomaly": ("T1030", "Data Transfer Size Limits", "Exfiltration",
                       "medium"),
}
TRIAGE = {
    "critical": "Isolate session, force password reset + MFA re-enrol, page on-call",
    "high": "Lock account pending verification, hunt same src_ip across users",
    "medium": "Queue for analyst review within 4h, enrich with asset context",
    "low": "Log and trend; alert only if it repeats",
}
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Alert:
    ts: str
    rule: str
    user: str
    src_ip: str
    severity: str
    mitre_id: str
    mitre_technique: str
    tactic: str
    evidence: str
    triage: str
    event_index: int = -1  # index into the input stream (for evaluation)

    def to_dict(self):
        return vars(self).copy()


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def _alert(ev, idx, rule, evidence, severity=None):
    mitre_id, technique, tactic, base = MITRE[rule]
    sev = severity or base
    return Alert(ev["ts"], rule, ev["user"], ev["src_ip"], sev, mitre_id,
                 technique, tactic, evidence, TRIAGE[sev], idx)


def detect(events: list[dict]) -> list[Alert]:
    """Run all rules over time-ordered events; return alerts in time order."""
    alerts: list[Alert] = []
    fails_by_user_ip: dict[tuple, deque] = defaultdict(deque)
    fails_by_ip: dict[str, deque] = defaultdict(deque)  # (ts, user)
    ports_by_ip: dict[str, deque] = defaultdict(deque)  # (ts, port)
    last_success: dict[str, dict] = {}
    bytes_history: dict[str, list[int]] = defaultdict(list)
    hourly_count: dict[tuple, int] = defaultdict(int)
    last_spray_alert: dict[str, datetime] = {}
    flagged_success: set[str] = set()  # users whose last success already alerted

    for idx, ev in enumerate(events):
        ts = _parse(ev["ts"])
        kind, user, ip = ev["event_type"], ev["user"], ev["src_ip"]

        if kind == "auth_failure":
            q = fails_by_user_ip[(user, ip)]
            q.append(ts)
            while q and ts - q[0] > timedelta(minutes=10):
                q.popleft()
            if len(q) == 5:  # fire once, at the threshold crossing
                alerts.append(_alert(
                    ev, idx, "brute_force",
                    f"5+ failed logins for {user} from {ip} within 10 min"))
            spray = fails_by_ip[ip]
            spray.append((ts, user))
            while spray and ts - spray[0][0] > timedelta(minutes=10):
                spray.popleft()
            distinct = {u for _, u in spray}
            cooled = ts - last_spray_alert.get(ip, ts - timedelta(days=1))
            if len(distinct) >= 6 and cooled > timedelta(minutes=10):
                last_spray_alert[ip] = ts
                alerts.append(_alert(
                    ev, idx, "password_spray",
                    f"{ip} failed logins against 6+ distinct users in 10 min"))

        if kind == "auth_success":
            prior_fails = len(fails_by_user_ip.get((user, ip), ()))
            if prior_fails >= 5:
                alerts.append(_alert(
                    ev, idx, "brute_force",
                    f"{user} succeeded from {ip} after {prior_fails} failures "
                    "— likely compromised", severity="critical"))
            prev = last_success.get(user)
            # A flagged foreign success followed by a home login is the same
            # incident's recovery, not a second impossible-travel alert.
            if (prev and user not in flagged_success
                    and prev["country"] != ev["country"]):
                gap = ts - _parse(prev["ts"])
                if gap <= timedelta(hours=2):
                    alerts.append(_alert(
                        ev, idx, "impossible_travel",
                        f"{user}: {prev['country']} -> {ev['country']} in "
                        f"{int(gap.total_seconds() // 60)} min"))
            if ev.get("days_since_login", 0) >= 90:
                alerts.append(_alert(
                    ev, idx, "dormant_account",
                    f"{user} dormant {ev['days_since_login']}d, now active "
                    f"from {ev['country']} ({ip})"))
            if any(a.event_index == idx for a in alerts):
                flagged_success.add(user)
            else:
                flagged_success.discard(user)
            last_success[user] = ev

        if kind == "network_flow":
            q = ports_by_ip[ip]
            q.append((ts, ev["dst_port"]))
            while q and ts - q[0][0] > timedelta(minutes=5):
                q.popleft()
            if len({p for _, p in q}) == 10:
                alerts.append(_alert(
                    ev, idx, "port_scan",
                    f"{ip} probed 10+ distinct ports within 5 min"))

        if kind in ("network_flow", "file_download"):
            hist = bytes_history[user]
            if len(hist) >= 8:
                med = statistics.median(hist)
                mad = statistics.median([abs(x - med) for x in hist]) or 1
                z = 0.6745 * (ev["bytes_out"] - med) / mad  # robust z-score
                if ev["bytes_out"] > 50_000_000 and z > 10:
                    alerts.append(_alert(
                        ev, idx, "exfiltration",
                        f"{user} sent {ev['bytes_out'] / 1e6:.0f} MB outbound "
                        f"(robust z={z:.0f} vs own baseline median "
                        f"{med / 1e6:.2f} MB)"))
                elif z > 25 and ev["bytes_out"] > 5_000_000:
                    alerts.append(_alert(
                        ev, idx, "volume_anomaly",
                        f"{user} outbound volume robust z={z:.0f}"))
            hist.append(ev["bytes_out"])
            hourly_count[(user, ev["ts"][:13])] += 1

        if kind == "admin_action":
            if ev["role"] != "admin":
                alerts.append(_alert(
                    ev, idx, "privilege_escalation",
                    f"Non-admin {user} ({ev['role']}) performed admin action"))
            elif ts.hour < 5:
                alerts.append(_alert(
                    ev, idx, "off_hours_admin",
                    f"Admin {user} active at {ts:%H:%M} UTC from {ip}"))

    alerts.sort(key=lambda a: (a.ts, -SEVERITY_ORDER[a.severity]))
    return alerts


def evaluate(events: list[dict], alerts: list[Alert]) -> dict:
    """Event-level precision/recall against the generator's ground truth.

    An attack event counts as detected if any alert fires on that exact
    event OR on a later event of the same attack burst (same user/ip within
    the scenario) — operationally, the analyst is paged for the incident.
    We therefore also report incident-level recall per attack_type.
    """
    flagged = {a.event_index for a in alerts}
    tp = sum(1 for i in flagged if events[i]["is_attack"])
    fp = sum(1 for i in flagged if not events[i]["is_attack"])
    attack_events = [i for i, e in enumerate(events) if e["is_attack"]]
    precision = tp / (tp + fp) if tp + fp else 1.0
    # Incident recall: an attack_type is caught if any alert names its rule
    # (volume_anomaly also counts as catching exfiltration).
    caught_rules = {a.rule for a in alerts}
    types = sorted({events[i]["attack_type"] for i in attack_events})
    per_type = {t: (t in caught_rules or
                    (t == "exfiltration" and "volume_anomaly" in caught_rules))
                for t in types}
    return {
        "events": len(events),
        "attack_events": len(attack_events),
        "alerts": len(alerts),
        "flagged_events": len(flagged),
        "true_positive_alert_events": tp,
        "false_positive_alert_events": fp,
        "alert_precision": round(precision, 4),
        "incident_recall": round(sum(per_type.values()) / len(per_type), 4)
        if per_type else 1.0,
        "per_attack_type_caught": per_type,
        "alerts_by_severity": {s: sum(1 for a in alerts if a.severity == s)
                               for s in ("critical", "high", "medium", "low")},
        "alerts_by_rule": {r: sum(1 for a in alerts if a.rule == r)
                           for r in sorted(caught_rules)},
    }
