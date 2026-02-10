from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS


def process(pkt, callback):

    print("PACKET RECEIVED")

    packet_data = {}

    if IP in pkt:

        packet_data["src"] = pkt[IP].src
        packet_data["dst"] = pkt[IP].dst

        # Protocol Detection Proper Order

        if TCP in pkt:
            packet_data["type"] = "TCP"
            packet_data["port"] = pkt[TCP].dport
            packet_data["sport"] = pkt[TCP].sport
            print("DEBUG TYPE: TCP")

        elif UDP in pkt:
            packet_data["type"] = "UDP"
            packet_data["port"] = pkt[UDP].dport
            print("DEBUG TYPE: UDP")

        elif ICMP in pkt:
            packet_data["type"] = "ICMP"
            print("DEBUG TYPE: ICMP")

        # DNS ONLY if UDP or TCP already exists
        if DNS in pkt:
            packet_data["dns"] = True

        if packet_data:
            callback(packet_data)


def start_sniffing(interface, callback):

    print(f"[*] Sniffing started on {interface}")

    sniff(
        iface=interface,
        prn=lambda pkt: process(pkt, callback),
        store=False
    )
