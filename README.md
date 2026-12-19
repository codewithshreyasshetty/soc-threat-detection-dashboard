# 🛡️ Real-Time SOC Threat Detection Dashboard

**Cybersecurity daily project — 19 Dec 2026.** A defensive detection engine
over streaming synthetic auth/network logs: rule-based + anomaly detection,
MITRE ATT&CK mapping, severity/triage on every alert, an incident timeline,
and a live dashboard. Synthetic data only (invented users, RFC 5737
documentation IPs) — no real traffic, nothing offensive.

**Live demo:** https://codewithshreyasshetty.github.io/soc-threat-detection-dashboard/

## Problem

SOC analysts drown in raw logs. The valuable output is not more logs — it is
a small number of deduplicated, explained alerts: *what* happened, *which
ATT&CK technique* it matches, *how severe* it is, and *what to do next*.
This project builds that pipeline end to end and measures it honestly
against labelled ground truth the detector never sees.

## Architecture

```
soc/generator.py   seeded synthetic logs + hidden ground-truth labels
        │          (normal baseline + 8 injected attack scenarios)
        ▼
soc/detection.py   streaming rules over trailing time windows
        │          + robust median/MAD anomaly score per user
        ▼
Alert              rule · severity · MITRE id/technique/tactic ·
                   evidence sentence · triage action · timestamp
        │
        ├── scripts/run_demo.py  → data/{sample_events,alerts,metrics}.json
        └── index.html           live dashboard (stream, feed, chart, MITRE table)
```

Detection rules:

| Rule | Signal | MITRE |
|---|---|---|
| `brute_force` | 5+ failures / user+IP / 10 min; success after = critical | T1110.001 Password Guessing |
| `password_spray` | one IP failing against 6+ distinct users / 10 min | T1110.003 Password Spraying |
| `impossible_travel` | success country changes within 2 h | T1078 Valid Accounts |
| `port_scan` | 10+ distinct dst ports / IP / 5 min | T1046 Network Service Discovery |
| `exfiltration` | outbound > 50 MB **and** robust z > 10 vs own baseline | T1048 Exfiltration Over Alternative Protocol |
| `volume_anomaly` | robust z > 25 and > 5 MB | T1030 Data Transfer Size Limits |
| `privilege_escalation` | non-admin performs an admin action | T1068 |
| `off_hours_admin` | admin action 00:00–05:00 UTC | T1078.002 Domain Accounts |
| `dormant_account` | login after 90+ dormant days | T1078 Valid Accounts |

Alert-fatigue controls (the part tutorials skip): password-spray alerts have
a 10-minute cooldown per IP, and a flagged foreign login followed by a home
login is treated as one incident's recovery — not a second
impossible-travel alert. Both were added after tests on other seeds exposed
duplicate/false alerts.

## Measured results (real run, seed 42)

`python3 scripts/run_demo.py`:

- **492 events** (63 labelled attack events), **10 alerts**
- **Alert precision 1.00** (10/10 flagged events are true attacks, 0 false positives)
- **Incident recall 1.00 — 8/8 attack types caught**
- Severity mix: 4 critical, 4 high, 2 medium
- Example: `rohan sent 480 MB outbound (robust z=1587 vs own baseline median 0.49 MB)` → critical, T1048
- **12/12 unit tests pass**, including precision ≥ 0.9 and recall 1.0 on seeds 1, 7 and 99

Honest limits: precision/recall are measured on synthetic scenarios I
designed, so they prove the pipeline and thresholds work as intended — not
real-world detection rates. Country-change is a crude impossible-travel
proxy (no distance/velocity model), and thresholds are hand-tuned constants
that a production SOC would calibrate per environment.

## Run it

```bash
python3 scripts/run_demo.py          # metrics + incident timeline, writes data/
python3 -m unittest discover -s tests -v
python3 -m http.server 8000          # then open http://localhost:8000
```

No dependencies — Python 3.10+ standard library only. No secrets, no `.env`.

## Interview talking points

- Why trailing-window streaming rules instead of batch queries (same code
  path works live; each rule is O(1) amortised with deques).
- Why median/MAD robust z-score instead of mean/std (attack traffic itself
  would inflate mean/std and hide the exfiltration).
- Why deduplication/cooldowns matter as much as detection (alert fatigue).
- How ground-truth labels kept out of the detector make precision/recall
  a measurement instead of a claim.
