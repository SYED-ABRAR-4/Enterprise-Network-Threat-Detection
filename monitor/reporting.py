import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

def file_hash(path):
    sha = hashlib.sha256()

    with open(path, "rb") as file:
        for block in iter(lambda: file.read(65536), b""):
            sha.update(block)

    return sha.hexdigest()

def utc_time(timestamp):
    return datetime.fromtimestamp(
        timestamp, timezone.utc
    ).isoformat()


def write_json(path, data):
    Path(path).write_text(
        json.dumps(data, indent=2),
        encoding="utf-8"
    )


def write_reports(out_dir, events, alerts, rejected, evidence_paths):
    out = Path(out_dir)
    reports = out / "reports"
    reports.mkdir(parents=True, exist_ok=False)

    event_lookup = {e["event_id"]: e for e in events}

    for a in alerts:
        references = [
            event_lookup[eid]["log_ref"]
            for eid in a["event_ids"]
        ]

        report = f"""# {a['alert_id']}: {a['name']}

Rule: {a['rule']}
Severity: {a['severity']}
Status: {a['status']}

Source IP: {a['src']}
Destination IP: {a['dst']}

Start UTC: {utc_time(a['start'])}
End UTC: {utc_time(a['ts'])}

## Observations
{json.dumps(a['observed'], indent=2)}

## Evidence
{', '.join(references)}

Evidence hashes: manifest.json

## Recommendation
Verify source authorization, investigate related
network events and preserve relevant evidence.

This alert requires analyst validation.
"""

        path = reports / f"{a['alert_id']}.md"
        path.write_text(report, encoding="utf-8")

    summary = {
        "events": len(events),
        "alerts": len(alerts),
        "rules": dict(Counter(a["rule"] for a in alerts)),
        "rejected_rows": rejected
    }

    manifest = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "files": [
            {
                "path": str(path),
                "sha256": file_hash(path)
            }
            for path in evidence_paths
        ]
    }

    write_json(out / "alerts.json", alerts)
    write_json(out / "summary.json", summary)
    write_json(out / "manifest.json", manifest)

    return summary