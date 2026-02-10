from config.settings import THREAT_SCORES
from detectors.port_scan import detect as portscan_detect
from detectors.ssh_bruteforce import detect as ssh_detect
from detectors.icmp_flood import detect as icmp_detect
from detectors.suspicious_ports import detect as suspicious_detect


def get_level(score):

    if score >= 8:
        return "CRITICAL"
    elif score >= 6:
        return "HIGH"
    elif score >= 4:
        return "MEDIUM"
    return "LOW"


def analyze(packet):

    alerts = []

    alerts += portscan_detect(packet)
    alerts += ssh_detect(packet)
    alerts += icmp_detect(packet)
    alerts += suspicious_detect(packet)

    if packet.get("type") == "DNS":

        alerts.append({
            "type": "DNS_ACTIVITY",
            "src": packet.get("src"),
            "score": THREAT_SCORES["DNS_ACTIVITY"]
        })

    for alert in alerts:
        alert["level"] = get_level(alert["score"])

    return alerts
