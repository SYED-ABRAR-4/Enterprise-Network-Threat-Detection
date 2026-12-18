import argparse
import json
from pathlib import Path

from monitor.config import load_config
from monitor.parser import load_events
from monitor.rules import run_rules
from monitor.storage import save_database
from monitor.reporting import write_reports

def main():
    ap = argparse.ArgumentParser(
        description="Analyze Zeek JSON logs"
    )

    ap.add_argument("--logs", required=True, type=Path)
    ap.add_argument("--pcap", type=Path)
    ap.add_argument("--config", default="config/lab.json", type=Path)
    ap.add_argument("--out", required=True, type=Path)

    args = ap.parse_args()

    try:
        cfg = load_config(args.config)

        paths = [args.config]

        for name in ("conn.log", "dns.log"):
            path = args.logs / name
            if path.is_file():
                paths.append(path)

        if args.pcap:
            if not args.pcap.is_file():
                raise FileNotFoundError("PCAP file not found")

            paths.append(args.pcap)

        events, rejected = load_events(args.logs)
        alerts = run_rules(events, cfg)

        args.out.mkdir(parents=True, exist_ok=False)

        save_database(
            args.out / "security.db",
            events,
            alerts
        )

        summary = write_reports(
            args.out, events, alerts, rejected, paths
        )

        print(json.dumps(summary, indent=2))

    except (OSError, ValueError, KeyError, TypeError) as exc:
        ap.exit(1, f"Analysis failed: {exc}\n")


if __name__ == "__main__":
    main()