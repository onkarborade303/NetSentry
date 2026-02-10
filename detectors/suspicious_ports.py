from config.settings import THREAT_SCORES

BAD_PORTS = [4444, 1337, 6666]


def detect(packet):

    alerts = []

    if packet.get("type") == "TCP":

        if packet.get("port") in BAD_PORTS:

            alerts.append({
                "type": "SUSPICIOUS_PORT",
                "src": packet.get("src"),
                "score": THREAT_SCORES["SUSPICIOUS_PORT"]
            })

    return alerts
