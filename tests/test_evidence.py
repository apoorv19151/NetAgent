from netagent.evidence import flow_to_evidence, flows_to_evidence
from netagent.models import DirectionStats, Flow

def test_flow_to_evidence_preserves_flow_statistics() -> None:
    flow = Flow(
        flow_id="flow-1",
        endpoint_a_ip="2001:db8::1",
        endpoint_a_port=12345,
        endpoint_b_ip="2001:db8::2",
        endpoint_b_port=443,
        protocol="6",
        start_time=10.0,
        end_time=12.5,
        a_to_b=DirectionStats(
            packet_count=3,
            byte_count=300,
            syn_count=1,
            syn_ack_count=0,
            ack_count=2,
            fin_count=1,
            rst_count=0,
        ),
        b_to_a=DirectionStats(
            packet_count=2,
            byte_count=200,
            syn_count=0,
            syn_ack_count=1,
            ack_count=1,
            fin_count=1,
            rst_count=0,
        ),
    )

    evidence = flow_to_evidence(flow)

    assert evidence["flow_id"] == "flow-1"
    assert evidence["protocol"] == "6"

    assert evidence["endpoint_a"] == {
        "ip": "2001:db8::1",
        "port": 12345,
    }

    assert evidence["endpoint_b"] == {
        "ip": "2001:db8::2",
        "port": 443,
    }

    assert evidence["duration"] == 2.5
    assert evidence["total_packets"] == 5
    assert evidence["total_bytes"] == 500

    assert evidence["a_to_b"]["packet_count"] == 3
    assert evidence["a_to_b"]["byte_count"] == 300
    assert evidence["a_to_b"]["syn_count"] == 1
    assert evidence["a_to_b"]["ack_count"] == 2

    assert evidence["b_to_a"]["packet_count"] == 2
    assert evidence["b_to_a"]["byte_count"] == 200
    assert evidence["b_to_a"]["syn_ack_count"] == 1

def test_flows_to_evidence_preserves_flow_order() -> None:
    flow_1 = Flow(
        flow_id="flow-1",
        endpoint_a_ip="10.0.0.1",
        endpoint_a_port=1234,
        endpoint_b_ip="10.0.0.2",
        endpoint_b_port=443,
        protocol="6",
        start_time=1.0,
        end_time=2.0,
        a_to_b=DirectionStats(),
        b_to_a=DirectionStats(),
    )

    flow_2 = Flow(
        flow_id="flow-2",
        endpoint_a_ip="2001:db8::1",
        endpoint_a_port=1234,
        endpoint_b_ip="2001:db8::2",
        endpoint_b_port=443,
        protocol="6",
        start_time=3.0,
        end_time=4.0,
        a_to_b=DirectionStats(),
        b_to_a=DirectionStats(),
    )

    evidence = flows_to_evidence([flow_1, flow_2])

    assert len(evidence) == 2
    assert evidence[0]["flow_id"] == "flow-1"
    assert evidence[1]["flow_id"] == "flow-2"
