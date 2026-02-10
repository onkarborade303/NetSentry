import argparse
from core.sniffer import start_sniffing
from core.analyzer import analyze
from core.responder import respond
from core.logger import log_alert
from config.settings import IGNORE_IPS


print("NetSentry PRO MAX Running...")


def handle_packet(packet):

    if packet.get("src") in IGNORE_IPS:
        return

    alerts = analyze(packet)

    for alert in alerts:

        print(
            f"[ALERT] {alert['type']} from {alert['src']} "
            f"| score={alert['score']} | level={alert['level']}"
        )

        log_alert(alert)
        respond(alert)


if __name__ == "__main__":

    parser = argparse.ArgumentParser()
    parser.add_argument("-i", "--interface", required=True)

    args = parser.parse_args()

    start_sniffing(args.interface, handle_packet)
