import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from soc import detect, evaluate, generate_events  # noqa: E402


def ev(ts, user="priya", role="analyst", ip="192.0.2.11", country="IN",
       kind="auth_failure", **kw):
    base = {"ts": ts, "user": user, "role": role, "src_ip": ip,
            "country": country, "event_type": kind, "success": kind != "auth_failure",
            "dst_port": 443, "bytes_out": 0, "days_since_login": 0,
            "is_attack": False, "attack_type": None}
    base.update(kw)
    return base


class TestRules(unittest.TestCase):
    def test_brute_force_fires_once_at_threshold(self):
        events = [ev(f"2026-12-19T02:0{i}:00+00:00") for i in range(9)]
        alerts = [a for a in detect(events) if a.rule == "brute_force"]
        self.assertEqual(len(alerts), 1)

    def test_success_after_brute_force_is_critical(self):
        events = [ev(f"2026-12-19T02:0{i}:00+00:00") for i in range(6)]
        events.append(ev("2026-12-19T02:07:00+00:00", kind="auth_success"))
        crit = [a for a in detect(events) if a.severity == "critical"]
        self.assertTrue(crit and "compromised" in crit[0].evidence)

    def test_single_typo_is_not_an_alert(self):
        self.assertEqual(detect([ev("2026-12-19T09:00:00+00:00")]), [])

    def test_password_spray_needs_distinct_users(self):
        events = [ev(f"2026-12-19T11:0{i}:00+00:00", user=f"u{i}",
                     ip="203.0.113.99") for i in range(6)]
        self.assertIn("password_spray", {a.rule for a in detect(events)})
        same_user = [ev(f"2026-12-19T11:0{i}:00+00:00", ip="203.0.113.99")
                     for i in range(6)]
        self.assertNotIn("password_spray",
                         {a.rule for a in detect(same_user)})

    def test_impossible_travel_window(self):
        fast = [ev("2026-12-19T09:00:00+00:00", kind="auth_success"),
                ev("2026-12-19T09:40:00+00:00", kind="auth_success",
                   country="DE", ip="198.51.100.44")]
        self.assertIn("impossible_travel", {a.rule for a in detect(fast)})
        slow = [fast[0], ev("2026-12-19T20:00:00+00:00",
                            kind="auth_success", country="DE",
                            ip="198.51.100.44")]
        self.assertNotIn("impossible_travel", {a.rule for a in detect(slow)})

    def test_port_scan_distinct_ports(self):
        scan = [ev(f"2026-12-19T14:00:{i:02d}+00:00", kind="network_flow",
                   user="unknown", role="none", dst_port=20 + i)
                for i in range(12)]
        self.assertIn("port_scan", {a.rule for a in detect(scan)})

    def test_privilege_escalation_and_off_hours(self):
        esc = [ev("2026-12-19T13:30:00+00:00", kind="admin_action",
                  role="engineer")]
        self.assertEqual(detect(esc)[0].rule, "privilege_escalation")
        night = [ev("2026-12-19T03:12:00+00:00", kind="admin_action",
                    role="admin", user="nina")]
        self.assertEqual(detect(night)[0].rule, "off_hours_admin")
        day = [ev("2026-12-19T11:12:00+00:00", kind="admin_action",
                  role="admin", user="nina")]
        self.assertEqual(detect(day), [])

    def test_dormant_account(self):
        events = [ev("2026-12-19T06:45:00+00:00", kind="auth_success",
                     days_since_login=143, country="NG")]
        self.assertIn("dormant_account", {a.rule for a in detect(events)})

    def test_every_alert_has_mitre_and_triage(self):
        for a in detect(generate_events()):
            self.assertTrue(a.mitre_id.startswith("T"))
            self.assertTrue(a.triage)


class TestEndToEnd(unittest.TestCase):
    def test_seeded_scenario_metrics(self):
        events = generate_events(seed=42)
        metrics = evaluate(events, detect(events))
        self.assertEqual(metrics["incident_recall"], 1.0, metrics)
        self.assertGreaterEqual(metrics["alert_precision"], 0.9, metrics)
        self.assertTrue(all(metrics["per_attack_type_caught"].values()))

    def test_other_seeds_stay_clean(self):
        for seed in (1, 7, 99):
            events = generate_events(seed=seed)
            metrics = evaluate(events, detect(events))
            self.assertEqual(metrics["incident_recall"], 1.0, (seed, metrics))
            self.assertGreaterEqual(metrics["alert_precision"], 0.9,
                                    (seed, metrics))

    def test_generator_is_deterministic_and_synthetic(self):
        self.assertEqual(generate_events(42), generate_events(42))
        ips = {e["src_ip"].rsplit(".", 1)[0] for e in generate_events()}
        self.assertTrue(ips <= {"192.0.2", "198.51.100", "203.0.113"}, ips)


if __name__ == "__main__":
    unittest.main()
