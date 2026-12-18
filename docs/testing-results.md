# Testing and False-Positive Analysis

## Test Environment

- Linux: Kali Linux
- Traffic generation: Scapy
- Traffic analysis: Zeek and Wireshark
- Test method: Offline synthetic PCAP analysis
- Dataset: Five security scenarios and one benign baseline

## Scenario Results

| Scenario | Events | Alerts | Detected Rules |
|---|---:|---:|---|
| Benign baseline | 3 | 0 | None |
| Vertical port scan | 25 | 3 | R01, R03, R13 |
| Horizontal port scan | 12 | 1 | R02 |
| Suspicious DNS activity | 110 | 113 | R04, R05, R06, R07, R13 |
| Abnormal outbound traffic | 21 | 4 | R08, R09, R10, R13 |
| Beaconing and inbound activity | 11 | 4 | R08, R11, R12, R13 |
| Total | 182 | 125 | All 13 rules |

## Evaluation Results

Evaluation unit: Rule presence per labeled capture.

| Metric | Result |
|---|---:|
| True positives | 17 |
| False positives | 0 |
| False negatives | 0 |
| True negatives | 61 |
| Precision | 100% |
| Recall | 100% |
| False-positive rate | 0% |

No unexpected or missed detection rules were observed
in the six labeled laboratory captures.

## Reproducibility

All six PCAP files were regenerated using the existing
Scapy simulation utility. SHA-256 comparisons confirmed
that the original and regenerated captures were identical.

Reanalysis produced the same event counts, alert counts
and rule-presence evaluation results.

## Potential False Positives

- Authorized vulnerability scanners may trigger port scan rules.
- Legitimate applications may generate frequent DNS requests.
- Previously unknown domains may be legitimate.
- Software updates and backups may trigger outbound volume alerts.
- Health checks may create periodic connections.

These alerts require analyst validation.

## Limitations

Testing was conducted using known synthetic captures.
The results do not establish detection accuracy on unseen
enterprise network traffic.

TCP scan captures generated Zeek warnings because they
contained only TCP control packets.

## Supporting Evidence

- evidence/lab_evaluation.txt
- evidence/reproduction_hashes.txt
- evidence/reproduction_evaluation.txt
- runs/*/summary.json
- runs/*/reports/
- runs/*/manifest.json