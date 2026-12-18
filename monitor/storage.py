import sqlite3
import json
from pathlib import Path

SCHEMA = """
CREATE TABLE network_events (
    event_id INTEGER PRIMARY KEY,
    timestamp REAL NOT NULL,
    source_ip TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    source_port INTEGER,
    destination_port INTEGER,
    protocol TEXT,
    event_type TEXT NOT NULL,
    details TEXT NOT NULL
);

CREATE TABLE security_alerts (
    alert_id TEXT PRIMARY KEY NOT NULL,
    rule_id TEXT NOT NULL,
    alert_name TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('Low','Medium','High','Critical')),
    source_ip TEXT NOT NULL,
    destination_ip TEXT,
    timestamp REAL NOT NULL,
    evidence TEXT NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE alert_events (
    alert_id TEXT NOT NULL REFERENCES security_alerts(alert_id),
    event_id INTEGER NOT NULL REFERENCES network_events(event_id),
    PRIMARY KEY (alert_id, event_id)
);

CREATE INDEX events_source_time
ON network_events(source_ip, timestamp);

CREATE INDEX alerts_source_time
ON security_alerts(source_ip, timestamp);
"""


def save_database(path, events, alerts):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    if path.exists():
        raise FileExistsError("Database already exists")

    db = sqlite3.connect(path)

    try:
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript(SCHEMA)

        with db:
            for e in events:
                db.execute(
                    "INSERT INTO network_events VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        e["event_id"], e["ts"], e["src"], e["dst"],
                        e.get("sport"), e.get("dport"), e.get("proto"),
                        e["type"], json.dumps(e)
                    )
                )

            for a in alerts:
                db.execute(
                    "INSERT INTO security_alerts VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        a["alert_id"], a["rule"], a["name"],
                        a["severity"], a["src"], a["dst"],
                        a["ts"], json.dumps(a), a["status"]
                    )
                )

                for eid in a["event_ids"]:
                    db.execute(
                        "INSERT INTO alert_events VALUES (?,?)",
                        (a["alert_id"], eid)
                    )
    finally:
        db.close()