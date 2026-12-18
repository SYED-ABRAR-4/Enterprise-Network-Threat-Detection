import unittest
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory

from monitor.config import load_config, is_internal
from monitor.parser import port, valid_ip, valid_timestamp
from monitor.parser import byte_count, load_events
from monitor.rules import sliding_windows, run_rules
from monitor.storage import save_database
from monitor.reporting import write_reports


class TestMonitor(unittest.TestCase):

    def setUp(self):
        self.cfg = load_config("config/lab.json")

    def test_config(self):
        self.assertTrue(is_internal("192.0.2.10", self.cfg))
        self.assertFalse(is_internal("198.51.100.20", self.cfg))

    def test_port(self):
        self.assertEqual(port(443), 443)
        self.assertIsNone(port(70000))
        self.assertIsNone(port(None))

    def test_ip(self):
        self.assertEqual(valid_ip("192.0.2.10"), "192.0.2.10")
        self.assertIsNone(valid_ip("999.1.1.1"))

    def test_timestamp(self):
        self.assertEqual(valid_timestamp(100), 100.0)
        self.assertIsNone(valid_timestamp(-1))

    def test_bytes(self):
        self.assertEqual(byte_count(1500), 1500)
        self.assertIsNone(byte_count(-10))

    def test_sliding_window(self):
        events = [{"ts": 0}, {"ts": 30}, {"ts": 70}]
        windows = list(sliding_windows(events, 60))

        self.assertEqual(windows[-1], [{"ts": 30}, {"ts": 70}])

    def test_lab_scenarios(self):
        expected = {
            "00_benign": set(),
            "01_vertical": {"R01", "R03", "R13"},
            "02_horizontal": {"R02"},
            "03_dns": {"R04", "R05", "R06", "R07", "R13"},
            "04_outbound": {"R08", "R09", "R10", "R13"},
            "05_beacon_inbound": {"R08", "R11", "R12", "R13"}
        }

        for case, rules in expected.items():
            with self.subTest(case=case):
                events, rejected = load_events(
                    Path("data/zeek") / case
                )
                alerts = run_rules(events, self.cfg)

                self.assertEqual({a["rule"] for a in alerts}, rules)
                self.assertEqual(rejected, 0)

    def test_database_and_reports(self):
        logs = Path("data/zeek/01_vertical")
        events, rejected = load_events(logs)
        alerts = run_rules(events, self.cfg)

        with TemporaryDirectory() as folder:
            path = Path(folder)

            save_database(path / "security.db", events, alerts)

            db = sqlite3.connect(path / "security.db")
            try:
                count = db.execute(
                    "SELECT COUNT(*) FROM network_events"
                ).fetchone()[0]

                self.assertEqual(count, len(events))
                self.assertEqual(
                    db.execute("PRAGMA foreign_key_check").fetchall(),
                    []
                )
            finally:
                db.close()

            write_reports(
                path, events, alerts, rejected,
                [logs / "conn.log"]
            )

            self.assertTrue((path / "summary.json").is_file())
            self.assertTrue((path / "manifest.json").is_file())
            self.assertTrue(
                (path / "reports/INC-00001.md").is_file()
            )


if __name__ == "__main__":
    unittest.main()