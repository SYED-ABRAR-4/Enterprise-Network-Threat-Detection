# Technical Documentation

## Module Description

| Module | Responsibility |
|---|---|
| config.py | Configuration loading and validation |
| parser.py | Zeek log parsing and field validation |
| rules.py | Detection, severity classification and correlation |
| storage.py | SQLite storage and evidence relationships |
| reporting.py | Automated reporting and SHA-256 hashing |
| main.py | Command-line execution and module integration |

## Detection Rules

| ID | Detection | Threshold | Severity |
|---|---|---|---|
| R01 | Vertical port scan | 15 unique ports in 60s | High |
| R02 | Horizontal port scan | 10 unique hosts in 60s | High |
| R03 | Failed connections | 20 failed connection indicators in 60s | Medium |
| R04 | DNS query burst | 50 queries in 60s | Medium |
| R05 | NXDOMAIN responses | 10 responses and 50% ratio in 300s | Medium |
| R06 | Suspicious DNS label | Length and entropy threshold | Medium |
| R07 | Unknown domain | Domain absent from baseline | Low |
| R08 | Unusual outbound port | 3 connections in 300s | Medium |
| R09 | Outbound data volume | 1 MiB in 600s | High |
| R10 | External destinations | 20 unique external hosts in 300s | Medium |
| R11 | Beaconing | 8 connections, CV <= 0.15 in 600s | Medium |
| R12 | Unexpected inbound port | 3 connections in 300s | High |
| R13 | Cross-rule correlation | 2 different rules in 600s | High |

## Detection Method

Network events are grouped using relevant source IP,
destination IP and port fields. Sliding time windows are
used for time-based detection. Thresholds are loaded
from config/lab.json.

## Database Design

The database contains network_events, security_alerts
and alert_events tables. Primary and foreign keys
maintain relationships between alerts and evidence.

## Evidence Handling

Incident reports contain event references, timestamps,
source and destination addresses, severity and observations.

SHA-256 hashes are calculated for input evidence files.
Hashing helps verify file integrity.

## Known Limitations

- Offline analysis rather than continuous live monitoring.
- Laboratory-specific thresholds.
- First threshold breach reported per group for time-based rules.
- Legitimate network activities may trigger alerts.
- Analyst validation is required before incident confirmation.