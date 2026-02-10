from collections import defaultdict
from config.settings import PORTSCAN_THRESHOLD, THREAT_SCORES

counter = defaultdict(int)


def detect(packet):

    alerts = []

    if packet.get("type") == "TCP":

        src = packet.get("src")
        counter[src] += 1

        if counter[src] >= PORTSCAN_THRESHOLD:

            alerts.append({
                "type": "PORT_SCAN",
                "src": src,
                "score": THREAT_SCORES["PORT_SCAN"]
            })

    return alerts
