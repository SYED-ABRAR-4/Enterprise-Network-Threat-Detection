# Network Architecture

```mermaid
flowchart TD
    A[Windows VS Code] -->|Remote SSH| B[Kali Linux]

    B --> C[Scapy Simulation]
    C --> D[Offline PCAP Files]

    D --> E[Wireshark]
    D --> F[Zeek Docker Container]

    F --> G[JSON Connection and DNS Logs]
    G --> H[Python Log Parser]

    I[Detection Configuration] --> J[13 Detection Rules]
    H --> J

    H --> K[(SQLite Database)]
    J --> K
    J --> L[Incident Report Generator]

    D --> M[SHA-256 Evidence Hashing]
    G --> M

    L --> N[Incident Reports and Alerts]
    M --> O[Evidence Manifest]
```

## Environment

- Host OS: Windows
- Laboratory OS: Kali Linux VM
- Development: VS Code Remote SSH
- Analysis: Zeek and Wireshark
- Traffic generation: Offline Scapy simulations
- Database: SQLite

## Lab Network

Internal network: 192.0.2.0/24

Simulated client: 192.0.2.10

Simulated server: 192.0.2.20

Simulated external host: 198.51.100.20

All traffic scenarios are offline synthetic captures.