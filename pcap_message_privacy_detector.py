from scapy.all import rdpcap, Raw
import re
from datetime import datetime
from twilio.rest import Client

print("=== PRIVACY LEAK DETECTOR STARTED ===\n")

# -------------------------
# PCAP FILE
# -------------------------
pcap_file = "traffic.pcap"
packets = rdpcap(pcap_file)

print(f"Total packets captured: {len(packets)}\n")

# -------------------------
# PRIVACY PATTERNS
# -------------------------
patterns = {
    "EMAIL": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "OTP": r"\b\d{4,6}\b",
    "PHONE": r"\b[6-9]\d{9}\b",
    "IP ADDRESS": r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
    "PASSWORD": r"(password|pwd|pass)\s*[:=]\s*\w+"
}

# -------------------------
# TWILIO SMS FUNCTION
# -------------------------
def send_sms(alert_type):
    account_sid = "ACd967861dd6564e3ec0808c39938addae"
    auth_token = "948e244a62e07a2def4cf0fe8ea33d3c"

    client = Client(account_sid, auth_token)

    message = client.messages.create(
        body=f"⚠ Privacy Leak Detected!\nType: {alert_type}",
        from_="+17656881782",   # Twilio number
        to="+918610341344"      # Your phone number
    )

    print("📱 SMS Alert Sent via Twilio")

# -------------------------
# DETECTION LOGIC
# -------------------------
alert_count = 0

print("📩 Monitoring Network Messages...\n")

for i, packet in enumerate(packets, start=1):

    if packet.haslayer(Raw):
        payload = packet[Raw].load.decode(errors="ignore")

        for key, pattern in patterns.items():
            if re.search(pattern, payload, re.IGNORECASE):
                time = datetime.now().strftime("%H:%M:%S")
                alert_count += 1

                print(f"[{time}] 📩 ALERT MESSAGE")
                print(f"➡ Packet No: {i}")
                print(f"⚠ Privacy Leak Detected: {key}")
                print("-" * 50)

                # SEND SMS ALERT
                # (Comment this line if you don't want real SMS)
                send_sms(key)

                break   # one alert per packet

# -------------------------
# FINAL REPORT
# -------------------------
print("\n=== SCAN COMPLETED ===")
print(f"Total Alerts Generated: {alert_count}")
