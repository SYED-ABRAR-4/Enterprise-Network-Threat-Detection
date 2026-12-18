# Development Log

Author: Syed Abrar

This retrospective development summary records the
implementation, debugging and testing activities.

| Stage | Development Activity | Result |
|---|---|---|
| 1 | Configured Kali Linux and VS Code Remote SSH | Development environment established |
| 2 | Encountered dependency conflicts installing Zeek through APT | Used Zeek through Docker |
| 3 | Organized project folders and configuration files | Corrected directory and file paths |
| 4 | Developed configuration validation | Tested port ranges, thresholds and internal IP classification |
| 5 | Implemented JSON log parsing | Tested IP, timestamp, port and byte validation |
| 6 | Implemented detection engine | Added 13 detection rules and sliding time windows |
| 7 | Debugged Python syntax and indentation errors | Corrected dictionary syntax and function indentation |
| 8 | Implemented SQLite storage | Created event, alert and evidence relationship tables |
| 9 | Implemented automated reporting | Generated incident reports and SHA-256 evidence manifests |
| 10 | Integrated modules through main.py | Successfully executed the complete analysis pipeline |
| 11 | Tested existing synthetic lab captures | Processed 182 events and generated 125 alerts |
| 12 | Evaluated rule presence against labeled captures | TP: 17, FP: 0, FN: 0, TN: 61 |
| 13 | Reused the existing simulation and evaluation utilities | Regenerated and verified six identical PCAP files |
| 14 | Repeated detection tests on regenerated captures | Reproduced the original evaluation results |

## Lessons Learned

- Consistent field names are important between modules.
- Configuration validation prevents invalid detection settings.
- Sliding time windows improve time-based event analysis.
- Evidence references connect incident reports to network records.
- Laboratory detection results cannot be treated as guaranteed
  real-world accuracy.