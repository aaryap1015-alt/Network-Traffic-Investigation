
# NetSleuth - Network Traffic Investigation

## Project Overview
NetSleuth is a Python-based network traffic investigation tool designed to analyze PCAP files and generate structured investigation reports.

## Objectives
- Capture network traffic using TShark.
- Analyze network packets using Scapy.
- Identify source and destination IP addresses.
- Detect protocol distribution.
- Extract DNS queries.
- Generate JSON investigation reports.
- Generate investigation casebooks.
- Verify evidence integrity using SHA-256.

## Technology Stack
- Python
- TShark
- Wireshark
- Scapy
- Pandas
- Linux (WSL2)
- JSON

## Project Structure

```text
Network_Traffic_Investigation/
├── captures/
├── cases/
├── reports/
├── scripts/
└── README.md
```

## Analysis Results

Initial test capture:
- Total packets: 7
- UDP packets: 3
- ARP packets: 4
- DNS queries: 0

## Security Disclaimer
This project is intended for educational purposes
and authorized network traffic analysis only.

## Author
Aarya Patil
