from scapy.all import ICMP, IP, IPv6, TCP, UDP, Ether, wrpcap
from netagent.parser import parse_pcap

def test_parse_tcp_packet(tmp_path):
    pcap_path = tmp_path / "test.pcap"

    packet = (
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=12345, dport=443, flags="S")
    )

    wrpcap(str(pcap_path), [packet])

    packets = parse_pcap(pcap_path)

    assert len(packets) == 1

    parsed = packets[0]

    assert parsed.src_ip == "10.0.0.1"
    assert parsed.dst_ip == "10.0.0.2"
    assert parsed.src_port == 12345
    assert parsed.dst_port == 443
    assert parsed.protocol == "6"
    assert parsed.tcp_flags == "S"

def test_parse_udp_packet(tmp_path):
    pcap_path = tmp_path / "test.pcap"

    packet = (
        IP(src="10.0.0.3", dst="10.0.0.4")
        / UDP(sport=5353, dport=53)
    )

    wrpcap(str(pcap_path), [packet])

    packets = parse_pcap(pcap_path)

    assert len(packets) == 1

    parsed = packets[0]

    assert parsed.src_ip == "10.0.0.3"
    assert parsed.dst_ip == "10.0.0.4"
    assert parsed.src_port == 5353
    assert parsed.dst_port == 53
    assert parsed.protocol == "17"
    assert parsed.tcp_flags is None

def test_parse_icmp_packet(tmp_path):
    pcap_path = tmp_path / "test.pcap"

    packet = (
        IP(src="10.0.0.5", dst="10.0.0.6")
        / ICMP()
    )

    wrpcap(str(pcap_path), [packet])

    packets = parse_pcap(pcap_path)

    assert len(packets) == 1

    parsed = packets[0]

    assert parsed.src_ip == "10.0.0.5"
    assert parsed.dst_ip == "10.0.0.6"
    assert parsed.protocol == "1"
    assert parsed.src_port is None
    assert parsed.dst_port is None
    assert parsed.tcp_flags is None

def test_skip_non_ip_packet(tmp_path):
    pcap_path = tmp_path / "test.pcap"

    packet = Ether() / b"not an IP packet"

    wrpcap(str(pcap_path), [packet])

    packets = parse_pcap(pcap_path)

    assert packets == []

def test_parse_multiple_packets(tmp_path):
    pcap_path = tmp_path / "test.pcap"

    packets_to_write = [
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=12345, dport=443, flags="S"),
        IP(src="10.0.0.2", dst="10.0.0.1")
        / TCP(sport=443, dport=12345, flags="SA"),
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=12345, dport=443, flags="A"),
    ]

    wrpcap(str(pcap_path), packets_to_write)

    packets = parse_pcap(pcap_path)

    assert len(packets) == 3
    assert packets[0].tcp_flags == "S"
    assert packets[1].tcp_flags == "SA"
    assert packets[2].tcp_flags == "A"

def test_parse_ipv6_tcp_packet(tmp_path):
    pcap_path = tmp_path / "test_ipv6.pcap"

    packet = (
        IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=12345, dport=443, flags="S")
    )

    wrpcap(str(pcap_path), [packet])

    packets = parse_pcap(pcap_path)

    assert len(packets) == 1

    parsed = packets[0]

    assert parsed.src_ip == "2001:db8::1"
    assert parsed.dst_ip == "2001:db8::2"
    assert parsed.src_port == 12345
    assert parsed.dst_port == 443
    assert parsed.protocol == "6"
    assert parsed.tcp_flags == "S"

def test_parse_ipv6_udp_packet(tmp_path):
    pcap_path = tmp_path / "test_ipv6_udp.pcap"

    packet = (
        IPv6(src="2001:db8::3", dst="2001:db8::4")
        / UDP(sport=5353, dport=53)
    )

    wrpcap(str(pcap_path), [packet])

    packets = parse_pcap(pcap_path)

    assert len(packets) == 1

    parsed = packets[0]

    assert parsed.src_ip == "2001:db8::3"
    assert parsed.dst_ip == "2001:db8::4"
    assert parsed.src_port == 5353
    assert parsed.dst_port == 53
    assert parsed.protocol == "17"
    assert parsed.tcp_flags is None
