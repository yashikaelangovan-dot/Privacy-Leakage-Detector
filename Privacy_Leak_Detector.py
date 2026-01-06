from scapy.all import rdpcap, Raw
import re

print("=== PRIVACY LEAK DETECTOR STARTED ===")

# Use full path for PCAP file
pcap_file = r"C:\Users\premn\OneDrive\Desktop\Privacy_Leak_Detector\traffic.pcap"

# Load packets
packets = rdpcap(pcap_file)

print("Total packets captured:", len(packets))

# Patterns for privacy data
patterns = {
    "EMAIL": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "PHONE NUMBER": r"\b\d{10}\b",
    "IP ADDRESS": r"\b\d{1,3}(?:\.\d{1,3}){3}\b",
    "LOCATION (LAT,LONG)": r"\d{1,2}\.\d+,\s*\d{1,3}\.\d+"
}

found_leaks = set()

# Analyze packets
for packet in packets:
    if packet.haslayer(Raw):
        try:
            payload = packet[Raw].load.decode(errors="ignore")
            for leak_type, pattern in patterns.items():
                if re.search(pattern, payload):
                    found_leaks.add(leak_type)
        except:
            pass

# Final Report
print("\n=== PRIVACY ANALYSIS REPORT ===")

if found_leaks:
    print("⚠️ Privacy-sensitive data detected:")
    for leak in found_leaks:
        print(" -", leak)
else:
    print("✅ No privacy leakage detected")

print("\n=== SCAN COMPLETED ===")