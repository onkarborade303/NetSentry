from collections import defaultdict
from config.settings import ICMP_THRESHOLD, THREAT_SCORES

icmp_counter = defaultdict(int)

def detect(packet):

    alerts = []

    if packet.get("type") == "ICMP":

        src = packet.get("src")
        icmp_counter[src] += 1

        if icmp_counter[src] >= ICMP_THRESHOLD:

            alerts.append({
                "type": "ICMP_FLOOD",
                "src": src,
                "score": THREAT_SCORES["ICMP_FLOOD"]
            })

    return alerts
