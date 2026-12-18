# Enterprise Network Threat Detection & Security Investigation System

## Project Overview
An offline network security monitoring prototype that analyzes
Zeek logs, detects suspicious network activities, stores alerts
in SQLite and generates structured investigation reports.

## Technology Stack
- Python
- Kali Linux
- Zeek (Docker)
- Wireshark
- Scapy
- SQLite
- Git and GitHub

## Features
- 13 configurable detection rules
- Port scanning and DNS anomaly detection
- Inbound and outbound traffic analysis
- IP-based threat correlation
- Severity classification
- Automated incident reports
- SHA-256 evidence integrity checks

## Testing Results
- Five simulated security scenarios and one benign baseline
- 182 network events processed
- 125 alerts generated
- 13 out of 13 detection rules triggered across test scenarios
- 17 true positives and 61 true negatives
- Zero unexpected or missed rules on the labeled lab captures
- Evaluation unit: Rule presence per labeled capture.

## Limitations
The system performs offline analysis of Zeek JSON logs.
Detection thresholds are laboratory-specific.
Alerts require analyst validation.
Results from synthetic captures do not establish real-world accuracy.

## Architecture
See docs/architecture.md.

## Author
Syed Abrar
## Setup

Requirements: Python 3, Docker, Wireshark and Git on Linux.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
sudo systemctl start docker
sudo docker pull zeek/zeek:lts
```

## Generate Synthetic PCAP Files

The simulation and evaluation utilities are reused lab tools.

To regenerate captures without overwriting the original evidence:

```bash
mkdir data/demo_reproduction
cd data/demo_reproduction
python ../../scripts/make_pcaps.py
cd ../..
```

## Analyze a PCAP with Zeek

```bash
mkdir -p data/zeek/demo_vertical

sudo docker run --rm --network none \
    --user "$(id -u):$(id -g)" \
    -v "$PWD/data/scenarios:/pcaps:ro" \
    -v "$PWD/data/zeek/demo_vertical:/logs" \
    -w /logs zeek/zeek:lts \
    zeek -r /pcaps/01_vertical.pcap LogAscii::use_json=T
```

## Run the Detection System

```bash
python -m monitor.main \
    --logs data/zeek/demo_vertical \
    --pcap data/scenarios/01_vertical.pcap \
    --config config/lab.json \
    --out runs/demo_vertical
```
Use a new output directory for each analysis run.

## Unit testing:
    
    python3 -m unittest discover -s tests -v

## Wireshark:
    
    wireshark data/scenarios/01_vertical.pcap

## SQLite Database Inspection

```bash
sqlite3 -readonly runs/demo_vertical/security.db
```

Run the following commands inside the SQLite prompt:

```sql
.tables
.headers on
.mode column
SELECT rule_id, severity FROM security_alerts;
.quit
```

## View Results

```bash
cat runs/demo_vertical/summary.json
cat runs/demo_vertical/reports/INC-00001.md
```

## Evaluate Lab Results

```bash
python scripts/evaluate.py \
    --labels config/expected_lab.json \
    --runs runs
```

## Safety

All tests use authorized offline synthetic packet captures.
No live network attacks are performed by the monitoring system.