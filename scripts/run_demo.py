#!/usr/bin/env python3
"""Generate synthetic logs, run detection, write data/ + print metrics."""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from soc import detect, evaluate, generate_events  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main(seed: int = 42) -> dict:
    events = generate_events(seed=seed)
    alerts = detect(events)
    metrics = evaluate(events, alerts)
    (ROOT / "data").mkdir(exist_ok=True)
    (ROOT / "data" / "sample_events.json").write_text(
        json.dumps(events[:200], indent=1))
    (ROOT / "data" / "alerts.json").write_text(
        json.dumps([a.to_dict() for a in alerts], indent=1))
    (ROOT / "data" / "metrics.json").write_text(json.dumps(metrics, indent=1))
    print(json.dumps(metrics, indent=1))
    print("\nIncident timeline:")
    for a in alerts:
        print(f"{a.ts} [{a.severity.upper():8}] {a.rule:22} "
              f"{a.mitre_id:10} {a.evidence}")
    return metrics


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 42)
