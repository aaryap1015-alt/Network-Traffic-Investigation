
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

REPORT = BASE_DIR / "reports" / "traffic_report.json"
PCAP = BASE_DIR / "captures" / "raw" / "first_capture.pcap"
CASES = BASE_DIR / "cases"

CASES.mkdir(exist_ok=True)

if not REPORT.exists():
    raise FileNotFoundError(f"Report not found: {REPORT}")

with open(REPORT, "r") as file:
    data = json.load(file)

now = datetime.now(timezone.utc)
case_id = now.strftime("NS-%Y%m%d-%H%M%S")

if PCAP.exists():
    sha256 = hashlib.sha256(PCAP.read_bytes()).hexdigest()
else:
    sha256 = "PCAP file not found"

total = data.get("total_packets", 0)
protocols = data.get("protocol_distribution", {})
sources = data.get("top_source_ips", [])
destinations = data.get("top_destination_ips", [])
dns = data.get("dns_queries", [])

lines = [
    "# NetSleuth Network Investigation Casebook",
    "",
    f"## Case ID: {case_id}",
    "",
    f"Generated: {now.isoformat()}",
    "**Investigation Type:** Network Traffic Analysis",
    "**Evidence File:** first_capture.pcap",
    f"**SHA-256:** `{sha256}`",
    "",
    "## 1. Investigation Summary",
    "",
    f"- Total packets analyzed: {total}",
    f"- Protocol distribution: {protocols}",
    "",
    "## 2. Source IP Addresses",
    ""
]

for ip, count in sources:
    lines.append(f"- `{ip}` — {count} packet(s)")

lines += ["", "## 3. Destination IP Addresses", ""]

for ip, count in destinations:
    lines.append(f"- `{ip}` — {count} packet(s)")

lines += ["", "## 4. DNS Investigation", ""]

if dns:
    for query in dns:
        lines.append(f"- {query}")
else:
    lines.append("- No DNS queries observed.")

lines += [
    "",
    "## 5. Analyst Observations",
    "",
    "- Findings are limited to captured packets.",
    "- No malicious activity is confirmed.",
    "- Further investigation is required.",
    "",
    "## 6. Evidence Integrity",
    "",
    f"- SHA-256: `{sha256}`",
    "- Preserve the original PCAP evidence.",
    "",
    "## 7. Investigation Conclusion",
    "",
    f"The analyzer processed {total} packets.",
    "Evidence is insufficient to establish malicious activity.",
    "",
    "Generated automatically by NetSleuth."
]

output = CASES / f"{case_id}_casebook.md"
output.write_text("\n".join(lines), encoding="utf-8")

print("\n========== NETSLEUTH CASEBOOK ==========")
print("Case ID:", case_id)
print("Packets analyzed:", total)
print("Evidence SHA-256:", sha256)
print("Casebook saved:", output)
print("========================================")
