from .models import DirectionStats, Flow

def _direction_evidence(stats: DirectionStats) -> dict:
    return {
        "packet_count": stats.packet_count,
        "byte_count": stats.byte_count,
        "syn_count": stats.syn_count,
        "syn_ack_count": stats.syn_ack_count,
        "ack_count": stats.ack_count,
        "fin_count": stats.fin_count,
        "rst_count": stats.rst_count,
    }

def flow_to_evidence(flow: Flow) -> dict:
    return {
        "flow_id": flow.flow_id,
        "protocol": flow.protocol,
        "endpoint_a": {
            "ip": flow.endpoint_a_ip,
            "port": flow.endpoint_a_port,
        },
        "endpoint_b": {
            "ip": flow.endpoint_b_ip,
            "port": flow.endpoint_b_port,
        },
        "start_time": flow.start_time,
        "end_time": flow.end_time,
        "duration": flow.duration,
        "total_packets": flow.total_packets,
        "total_bytes": flow.total_bytes,
        "a_to_b": _direction_evidence(flow.a_to_b),
        "b_to_a": _direction_evidence(flow.b_to_a),
    }

def flows_to_evidence(flows: list[Flow]) -> list[dict]:
    return [flow_to_evidence(flow) for flow in flows]
