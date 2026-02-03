#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

import yaml


@dataclass
class Hit:
    rule_id: str
    title: str
    level: str
    event: Dict[str, Any]


def load_rule(path: Path) -> Dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8-sig", errors="ignore"))


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    events = []
    for line in path.read_text(encoding="utf-8-sig", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        events.append(json.loads(line))
    return events


def endswith_any(value: str, suffixes: List[str]) -> bool:
    v = (value or "").lower()
    return any(v.endswith(s.lower()) for s in suffixes)


def contains_any(value: str, needles: List[str]) -> bool:
    v = (value or "").lower()
    return any(n.lower() in v for n in needles)


def match_selection(event: Dict[str, Any], selection: Dict[str, Any]) -> bool:
    for key, cond in selection.items():
        # Example keys: "Image|endswith", "CommandLine|contains"
        if "|endswith" in key:
            field = key.split("|", 1)[0]
            if not endswith_any(str(event.get(field, "")), cond):
                return False
        elif "|contains" in key:
            field = key.split("|", 1)[0]
            if not contains_any(str(event.get(field, "")), cond):
                return False
        else:
            # direct equality fallback
            field = key
            if str(event.get(field, "")) != str(cond):
                return False
    return True


def run(rule: Dict[str, Any], events: List[Dict[str, Any]]) -> List[Hit]:
    det = rule.get("detection", {})
    selection = det.get("selection", {})
    hits: List[Hit] = []

    for ev in events:
        if match_selection(ev, selection):
            hits.append(
                Hit(
                    rule_id=rule.get("id", "UNKNOWN"),
                    title=rule.get("title", "Untitled"),
                    level=rule.get("level", "unknown"),
                    event=ev,
                )
            )
    return hits


def main() -> int:
    ap = argparse.ArgumentParser(description="Mini Sigma-style rule matcher for JSONL logs.")
    ap.add_argument("--rule", required=True, help="Path to YAML rule file")
    ap.add_argument("--log", required=True, help="Path to JSONL log file")
    ap.add_argument("--outdir", default="reports", help="Output directory")
    args = ap.parse_args()

    rule_path = Path(args.rule)
    log_path = Path(args.log)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    rule = load_rule(rule_path)
    events = load_jsonl(log_path)

    hits = run(rule, events)

    out_json = outdir / "results.json"
    out_json.write_text(
        json.dumps([h.__dict__ for h in hits], indent=2),
        encoding="utf-8-sig",
    )

    print(f"[OK] Rule: {rule.get('id')} - {rule.get('title')}")
    print(f"[OK] Events scanned: {len(events)}")
    print(f"[OK] Hits: {len(hits)}")
    print(f"[OK] Wrote: {out_json}")

    # Print brief hits
    for h in hits:
        ev = h.event
        print(f"- HIT {h.rule_id} on Host={ev.get('Host')} User={ev.get('User')} Image={ev.get('Image')}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

