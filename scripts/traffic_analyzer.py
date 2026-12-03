
from scapy.all import rdpcap, IP, TCP, UDP, DNSQR, ARP
from collections import Counter
from pathlib import Path
import json

PCAP_FILE = "captures/raw/first_capture.pcap"

packets = rdpcap(PCAP_FILE)

protocols = Counter()
source_ips = Counter()
destination_ips = Counter()
dns_queries = []

for packet in packets:

    if packet.haslayer(IP):
        ip = packet[IP]

        source_ips[ip.src] += 1
        destination_ips[ip.dst] += 1

        if packet.haslayer(TCP):
            protocols["TCP"] += 1

        elif packet.haslayer(UDP):
            protocols["UDP"] += 1

        else:
            protocols["OTHER_IP"] += 1

        if packet.haslayer(DNSQR):
            query = packet[DNSQR].qname.decode(
                errors="replace"
            ).rstrip(".")

            dns_queries.append(query)

    elif packet.haslayer(ARP):
        protocols["ARP"] += 1

report = {
    "total_packets": len(packets),
    "protocol_distribution": dict(protocols),
    "top_source_ips": source_ips.most_common(10),
    "top_destination_ips": destination_ips.most_common(10),
    "dns_queries": dns_queries
}

Path("reports").mkdir(exist_ok=True)

with open("reports/traffic_report.json", "w") as file:
    json.dump(report, file, indent=4)

print("\n===== NETSLEUTH TRAFFIC REPORT =====")
print("Total packets:", len(packets))
print("Protocols:", dict(protocols))
print("Source IPs:", source_ips)
print("Destination IPs:", destination_ips)
print("DNS queries:", dns_queries)
print("\nReport saved successfully!")
