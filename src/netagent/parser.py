from pathlib import Path
from scapy.all import IP, TCP, UDP, rdpcap
from .models import Packet

def parse_pcap(path: str | Path) -> list[Packet]:
    packets = rdpcap(str(path))
    result: list[Packet] = []

    for packet in packets:
        if not packet.haslayer(IP):
            continue

        ip = packet[IP]

        src_port = None
        dst_port = None
        tcp_flags = None

        if packet.haslayer(TCP):
            transport = packet[TCP]
            src_port = int(transport.sport)
            dst_port = int(transport.dport)
            tcp_flags = str(transport.flags)

        elif packet.haslayer(UDP):
            transport = packet[UDP]
            src_port = int(transport.sport)
            dst_port = int(transport.dport)

        result.append(
            Packet(
                timestamp=float(packet.time),
                src_ip=ip.src,
                dst_ip=ip.dst,
                protocol=str(ip.proto),
                length=len(packet),
                src_port=src_port,
                dst_port=dst_port,
                tcp_flags=tcp_flags,
            )
        )

    return result
    