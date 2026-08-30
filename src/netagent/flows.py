from collections import OrderedDict
from .models import DirectionStats, Flow, Packet

def _source_endpoint(packet: Packet) -> tuple[str, int | None]:
    return packet.src_ip, packet.src_port

def _flow_key(packet: Packet) -> tuple:
    forward = _source_endpoint(packet)
    reverse = (packet.dst_ip, packet.dst_port)

    endpoints = sorted([forward, reverse])

    return (
        packet.protocol,
        tuple(endpoints),
    )

def _update_direction(stats: DirectionStats, packet: Packet) -> None:
    stats.packet_count += 1
    stats.byte_count += packet.length

    if not packet.tcp_flags:
        return

    flags = packet.tcp_flags

    if "S" in flags and "A" not in flags:
        stats.syn_count += 1

    if "S" in flags and "A" in flags:
        stats.syn_ack_count += 1

    if "A" in flags:
        stats.ack_count += 1

    if "F" in flags:
        stats.fin_count += 1

    if "R" in flags:
        stats.rst_count += 1

def aggregate_flows(packets: list[Packet]) -> list[Flow]:
    flows: OrderedDict[tuple, Flow] = OrderedDict()

    for packet in packets:
        key = _flow_key(packet)

        if key not in flows:
            endpoint_a, endpoint_b = sorted(
                [
                    _source_endpoint(packet),
                    (packet.dst_ip, packet.dst_port),
                ]
            )

            flows[key] = Flow(
                flow_id=f"flow-{len(flows) + 1}",
                endpoint_a_ip=endpoint_a[0],
                endpoint_a_port=endpoint_a[1],
                endpoint_b_ip=endpoint_b[0],
                endpoint_b_port=endpoint_b[1],
                protocol=packet.protocol,
                start_time=packet.timestamp,
                end_time=packet.timestamp,
                a_to_b=DirectionStats(),
                b_to_a=DirectionStats(),
            )

        flow = flows[key]

        flow.start_time = min(flow.start_time, packet.timestamp)
        flow.end_time = max(flow.end_time, packet.timestamp)

        packet_endpoint = _source_endpoint(packet)
        endpoint_a = (flow.endpoint_a_ip, flow.endpoint_a_port)
        endpoint_b = (flow.endpoint_b_ip, flow.endpoint_b_port)

        if packet_endpoint == endpoint_a:
            _update_direction(flow.a_to_b, packet)
        elif packet_endpoint == endpoint_b:
            _update_direction(flow.b_to_a, packet)

    return list(flows.values())
