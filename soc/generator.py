"""Seeded synthetic auth/network log generator with ground-truth labels.

Defensive demo data only: invented users, RFC 5737 documentation IPs
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and no real traffic.
The detector never reads the ``is_attack`` / ``attack_type`` label fields;
they exist solely so precision/recall can be measured honestly.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

USERS = [
    # name, role, home country
    ("aarav", "analyst", "IN"), ("priya", "analyst", "IN"),
    ("meera", "engineer", "IN"), ("rohan", "engineer", "IN"),
    ("sana", "engineer", "AE"), ("kenji", "engineer", "JP"),
    ("lucia", "analyst", "ES"), ("omar", "admin", "AE"),
    ("nina", "admin", "DE"), ("vikram", "engineer", "IN"),
    ("tara", "analyst", "IN"), ("dev", "engineer", "IN"),
]
HOME_IP = {name: f"192.0.2.{10 + i}" for i, (name, _, _) in enumerate(USERS)}


def _ev(ts, user, role, ip, country, kind, *, success=True, port=443,
        bytes_out=0, is_attack=False, attack_type=None, days_since_login=0):
    return {
        "ts": ts.isoformat(), "user": user, "role": role, "src_ip": ip,
        "country": country, "event_type": kind, "success": success,
        "dst_port": port, "bytes_out": bytes_out,
        "days_since_login": days_since_login,
        "is_attack": is_attack, "attack_type": attack_type,
    }


def generate_events(seed: int = 42, days: int = 3) -> list[dict]:
    """Normal baseline traffic plus injected, labelled attack scenarios."""
    rng = random.Random(seed)
    start = datetime(2026, 12, 16, 0, 0, tzinfo=timezone.utc)
    events: list[dict] = []

    # ---- normal baseline: office hours, home country/IP, modest bytes ----
    for day in range(days):
        for name, role, country in USERS:
            base = start + timedelta(days=day, hours=rng.randint(8, 10),
                                     minutes=rng.randint(0, 59))
            events.append(_ev(base, name, role, HOME_IP[name], country,
                              "auth_success", days_since_login=1))
            if rng.random() < 0.25:  # occasional typo'd password
                events.append(_ev(base - timedelta(minutes=2), name, role,
                                  HOME_IP[name], country, "auth_failure",
                                  success=False))
            for _ in range(rng.randint(6, 14)):
                ts = base + timedelta(minutes=rng.randint(5, 480))
                kind = rng.choice(["network_flow"] * 6 + ["file_download"])
                events.append(_ev(
                    ts, name, role, HOME_IP[name], country, kind,
                    port=rng.choice([443, 443, 443, 80, 53]),
                    bytes_out=rng.randint(2_000, 900_000)))
            if role == "admin" and rng.random() < 0.8:
                events.append(_ev(base + timedelta(hours=2), name, role,
                                  HOME_IP[name], country, "admin_action"))

    def at(day, hour, minute=0):
        return start + timedelta(days=day, hours=hour, minutes=minute)

    # ---- injected attacks (labelled ground truth) ----
    # 1. Brute force: 14 failures then a success, one user, foreign IP.
    for i in range(14):
        events.append(_ev(at(1, 2, i), "priya", "analyst", "203.0.113.77",
                          "RU", "auth_failure", success=False,
                          is_attack=True, attack_type="brute_force"))
    events.append(_ev(at(1, 2, 15), "priya", "analyst", "203.0.113.77", "RU",
                      "auth_success", is_attack=True,
                      attack_type="brute_force"))
    # 2. Password spray: one IP, many users, few failures each.
    for i, (name, role, _) in enumerate(USERS[:9]):
        for j in range(2):
            events.append(_ev(at(1, 11, i * 2 + j), name, role,
                              "203.0.113.99", "BR", "auth_failure",
                              success=False, is_attack=True,
                              attack_type="password_spray"))
    # 3. Impossible travel: success in IN, then DE 40 minutes later.
    events.append(_ev(at(2, 9, 0), "meera", "engineer", HOME_IP["meera"],
                      "IN", "auth_success"))
    events.append(_ev(at(2, 9, 40), "meera", "engineer", "198.51.100.44",
                      "DE", "auth_success", is_attack=True,
                      attack_type="impossible_travel"))
    # 4. Port scan: 24 distinct ports in 4 minutes from one IP.
    for i, port in enumerate(range(20, 44)):
        events.append(_ev(at(2, 14, 0) + timedelta(seconds=i * 10),
                          "unknown", "none", "203.0.113.55", "CN",
                          "network_flow", port=port, bytes_out=120,
                          is_attack=True, attack_type="port_scan"))
    # 5. Data exfiltration: huge outbound transfer vs the user's baseline.
    events.append(_ev(at(2, 16, 20), "rohan", "engineer", HOME_IP["rohan"],
                      "IN", "file_download", bytes_out=480_000_000,
                      is_attack=True, attack_type="exfiltration"))
    events.append(_ev(at(1, 15, 5), "tara", "analyst", HOME_IP["tara"],
                      "IN", "file_download", bytes_out=260_000_000,
                      is_attack=True, attack_type="exfiltration"))
    # 6. Off-hours admin action + privilege escalation by a non-admin.
    events.append(_ev(at(2, 3, 12), "nina", "admin", "198.51.100.9", "DE",
                      "admin_action", is_attack=True,
                      attack_type="off_hours_admin"))
    events.append(_ev(at(2, 13, 30), "dev", "engineer", HOME_IP["dev"],
                      "IN", "admin_action", is_attack=True,
                      attack_type="privilege_escalation"))
    # 7. Dormant account reactivation from a new country.
    events.append(_ev(at(2, 6, 45), "lucia", "analyst", "203.0.113.31",
                      "NG", "auth_success", days_since_login=143,
                      is_attack=True, attack_type="dormant_account"))

    events.sort(key=lambda e: e["ts"])
    return events
