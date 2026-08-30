import pytest

from netagent.flows import aggregate_flows
from netagent.models import Packet

def test_successful_tcp_handshake():
    packets = [
        Packet(
            timestamp=1.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="6",
            length=74,
            src_port=12345,
            dst_port=443,
            tcp_flags="S",
        ),
        Packet(
            timestamp=1.1,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            protocol="6",
            length=74,
            src_port=443,
            dst_port=12345,
            tcp_flags="SA",
        ),
        Packet(
            timestamp=1.2,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="6",
            length=60,
            src_port=12345,
            dst_port=443,
            tcp_flags="A",
        ),
    ]

    flows = aggregate_flows(packets)

    assert len(flows) == 1

    flow = flows[0]

    assert flow.total_packets == 3
    assert flow.total_bytes == 208
    assert flow.start_time == 1.0
    assert flow.end_time == 1.2
    assert flow.duration == pytest.approx(0.2)

    assert flow.a_to_b.packet_count == 2
    assert flow.a_to_b.syn_count == 1
    assert flow.a_to_b.ack_count == 1

    assert flow.b_to_a.packet_count == 1
    assert flow.b_to_a.syn_ack_count == 1

def test_syn_without_response():
    packets = [
        Packet(
            timestamp=1.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="6",
            length=74,
            src_port=12345,
            dst_port=443,
            tcp_flags="S",
        ),
        Packet(
            timestamp=2.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="6",
            length=74,
            src_port=12346,
            dst_port=443,
            tcp_flags="S",
        ),
    ]

    flows = aggregate_flows(packets)

    assert len(flows) == 2

    for flow in flows:
        assert flow.a_to_b.syn_count == 1
        assert flow.b_to_a.packet_count == 0
        assert flow.b_to_a.syn_ack_count == 0

def test_rst_response():
    packets = [
        Packet(
            timestamp=1.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="6",
            length=74,
            src_port=12345,
            dst_port=443,
            tcp_flags="S",
        ),
        Packet(
            timestamp=1.1,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            protocol="6",
            length=54,
            src_port=443,
            dst_port=12345,
            tcp_flags="R",
        ),
    ]

    flows = aggregate_flows(packets)

    assert len(flows) == 1

    flow = flows[0]

    assert flow.a_to_b.syn_count == 1
    assert flow.b_to_a.rst_count == 1

def test_bidirectional_application_traffic():
    packets = [
        Packet(
            timestamp=1.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="6",
            length=100,
            src_port=12345,
            dst_port=443,
        ),
        Packet(
            timestamp=1.1,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            protocol="6",
            length=200,
            src_port=443,
            dst_port=12345,
        ),
        Packet(
            timestamp=1.2,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="6",
            length=150,
            src_port=12345,
            dst_port=443,
        ),
    ]

    flows = aggregate_flows(packets)

    assert len(flows) == 1

    flow = flows[0]

    assert flow.a_to_b.packet_count == 2
    assert flow.a_to_b.byte_count == 250

    assert flow.b_to_a.packet_count == 1
    assert flow.b_to_a.byte_count == 200

    assert flow.total_packets == 3
    assert flow.total_bytes == 450

def test_udp_one_way_traffic():
    packets = [
        Packet(
            timestamp=1.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="17",
            length=80,
            src_port=53000,
            dst_port=53,
        ),
        Packet(
            timestamp=1.1,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="17",
            length=90,
            src_port=53000,
            dst_port=53,
        ),
    ]

    flows = aggregate_flows(packets)

    assert len(flows) == 1

    flow = flows[0]

    assert flow.a_to_b.packet_count == 2
    assert flow.a_to_b.byte_count == 170

    assert flow.b_to_a.packet_count == 0
    assert flow.b_to_a.byte_count == 0

def test_endpoint_assignment_does_not_depend_on_packet_order():
    packets = [
        Packet(
            timestamp=1.0,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            protocol="6",
            length=100,
            src_port=443,
            dst_port=12345,
        ),
        Packet(
            timestamp=1.1,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="6",
            length=200,
            src_port=12345,
            dst_port=443,
        ),
        Packet(
            timestamp=1.2,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            protocol="6",
            length=150,
            src_port=443,
            dst_port=12345,
        ),
    ]

    flows = aggregate_flows(packets)

    assert len(flows) == 1

    flow = flows[0]

    assert (flow.endpoint_a_ip, flow.endpoint_a_port) == (
        "10.0.0.1",
        12345,
    )
    assert (flow.endpoint_b_ip, flow.endpoint_b_port) == (
        "10.0.0.2",
        443,
    )

    assert flow.a_to_b.packet_count == 1
    assert flow.a_to_b.byte_count == 200

    assert flow.b_to_a.packet_count == 2
    assert flow.b_to_a.byte_count == 250

def test_reversing_packet_order_preserves_flow_identity_and_direction():
    packets = [
        Packet(
            timestamp=1.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="6",
            length=200,
            src_port=12345,
            dst_port=443,
        ),
        Packet(
            timestamp=1.1,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            protocol="6",
            length=100,
            src_port=443,
            dst_port=12345,
        ),
        Packet(
            timestamp=1.2,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            protocol="6",
            length=150,
            src_port=443,
            dst_port=12345,
        ),
    ]

    reversed_packets = list(reversed(packets))

    flow = aggregate_flows(packets)[0]
    reversed_flow = aggregate_flows(reversed_packets)[0]

    assert (
        flow.endpoint_a_ip,
        flow.endpoint_a_port,
        flow.endpoint_b_ip,
        flow.endpoint_b_port,
    ) == (
        reversed_flow.endpoint_a_ip,
        reversed_flow.endpoint_a_port,
        reversed_flow.endpoint_b_ip,
        reversed_flow.endpoint_b_port,
    )

    assert flow.a_to_b.packet_count == reversed_flow.a_to_b.packet_count
    assert flow.a_to_b.byte_count == reversed_flow.a_to_b.byte_count
    assert flow.b_to_a.packet_count == reversed_flow.b_to_a.packet_count
    assert flow.b_to_a.byte_count == reversed_flow.b_to_a.byte_count

def test_tcp_fin_ack_counts_both_flags():
    packets = [
        Packet(
            timestamp=1.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="6",
            length=60,
            src_port=12345,
            dst_port=443,
            tcp_flags="FA",
        ),
    ]

    flow = aggregate_flows(packets)[0]

    assert flow.a_to_b.fin_count == 1
    assert flow.a_to_b.ack_count == 1

def test_tcp_rst_ack_counts_both_flags():
    packets = [
        Packet(
            timestamp=1.0,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            protocol="6",
            length=60,
            src_port=443,
            dst_port=12345,
            tcp_flags="RA",
        ),
    ]

    flow = aggregate_flows(packets)[0]

    assert flow.b_to_a.rst_count == 1
    assert flow.b_to_a.ack_count == 1

def test_ipv6_tcp_bidirectional_flow():
    packets = [
        Packet(
            timestamp=1.0,
            src_ip="2001:db8::1",
            dst_ip="2001:db8::2",
            protocol="6",
            length=80,
            src_port=12345,
            dst_port=443,
            tcp_flags="S",
        ),
        Packet(
            timestamp=1.1,
            src_ip="2001:db8::2",
            dst_ip="2001:db8::1",
            protocol="6",
            length=80,
            src_port=443,
            dst_port=12345,
            tcp_flags="SA",
        ),
        Packet(
            timestamp=1.2,
            src_ip="2001:db8::1",
            dst_ip="2001:db8::2",
            protocol="6",
            length=100,
            src_port=12345,
            dst_port=443,
            tcp_flags="A",
        ),
        Packet(
            timestamp=1.3,
            src_ip="2001:db8::2",
            dst_ip="2001:db8::1",
            protocol="6",
            length=150,
            src_port=443,
            dst_port=12345,
        ),
    ]

    flows = aggregate_flows(packets)

    assert len(flows) == 1

    flow = flows[0]

    assert (flow.endpoint_a_ip, flow.endpoint_a_port) == (
        "2001:db8::1",
        12345,
    )
    assert (flow.endpoint_b_ip, flow.endpoint_b_port) == (
        "2001:db8::2",
        443,
    )

    assert flow.protocol == "6"

    assert flow.total_packets == 4
    assert flow.total_bytes == 410

    assert flow.a_to_b.packet_count == 2
    assert flow.a_to_b.byte_count == 180
    assert flow.a_to_b.syn_count == 1
    assert flow.a_to_b.ack_count == 1

    assert flow.b_to_a.packet_count == 2
    assert flow.b_to_a.byte_count == 230
    assert flow.b_to_a.syn_ack_count == 1

    assert flow.start_time == 1.0
    assert flow.end_time == 1.3
    assert flow.duration == pytest.approx(0.3)

def test_ipv6_udp_bidirectional_flow():
    packets = [
        Packet(
            timestamp=2.0,
            src_ip="2001:db8::3",
            dst_ip="2001:db8::4",
            protocol="17",
            length=120,
            src_port=5353,
            dst_port=53,
        ),
        Packet(
            timestamp=2.1,
            src_ip="2001:db8::4",
            dst_ip="2001:db8::3",
            protocol="17",
            length=200,
            src_port=53,
            dst_port=5353,
        ),
        Packet(
            timestamp=2.2,
            src_ip="2001:db8::3",
            dst_ip="2001:db8::4",
            protocol="17",
            length=140,
            src_port=5353,
            dst_port=53,
        ),
    ]

    flows = aggregate_flows(packets)

    assert len(flows) == 1

    flow = flows[0]

    assert (flow.endpoint_a_ip, flow.endpoint_a_port) == (
        "2001:db8::3",
        5353,
    )
    assert (flow.endpoint_b_ip, flow.endpoint_b_port) == (
        "2001:db8::4",
        53,
    )

    assert flow.protocol == "17"

    assert flow.a_to_b.packet_count == 2
    assert flow.a_to_b.byte_count == 260

    assert flow.b_to_a.packet_count == 1
    assert flow.b_to_a.byte_count == 200

    assert flow.total_packets == 3
    assert flow.total_bytes == 460

    assert flow.start_time == 2.0
    assert flow.end_time == 2.2
    assert flow.duration == pytest.approx(0.2)
