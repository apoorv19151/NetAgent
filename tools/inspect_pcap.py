import sys

from netagent.flows import aggregate_flows
from netagent.parser import parse_pcap

def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python tools/inspect_pcap.py <pcap>")
        raise SystemExit(1)

    path = sys.argv[1]

    packets = parse_pcap(path)
    flows = aggregate_flows(packets)

    print(f"Packets parsed: {len(packets)}")
    print(f"Flows found:    {len(flows)}")

    protocols = {}

    for packet in packets:
        protocols[packet.protocol] = protocols.get(packet.protocol, 0) + 1

    print("\nProtocols:")

    for protocol, count in sorted(protocols.items()):
        print(f"  {protocol}: {count}")

    print("\nFlows:")

    for flow in flows:
        print(
            f"\n  {flow.flow_id}"
            f"\n    {flow.endpoint_a_ip}:{flow.endpoint_a_port}"
            f" ↔ {flow.endpoint_b_ip}:{flow.endpoint_b_port}"
            f"\n    protocol: {flow.protocol}"
            f"\n    duration: {flow.duration:.6f}s"
            f"\n    packets:  {flow.total_packets}"
            f"\n    bytes:    {flow.total_bytes}"
            f"\n    A → B:    {flow.a_to_b.packet_count} packets, "
            f"{flow.a_to_b.byte_count} bytes"
            f"\n    B → A:    {flow.b_to_a.packet_count} packets, "
            f"{flow.b_to_a.byte_count} bytes"
            f"\n    SYN:      {flow.a_to_b.syn_count + flow.b_to_a.syn_count}"
            f"\n    SYN-ACK:  {flow.a_to_b.syn_ack_count + flow.b_to_a.syn_ack_count}"
            f"\n    FIN:      {flow.a_to_b.fin_count + flow.b_to_a.fin_count}"
            f"\n    RST:      {flow.a_to_b.rst_count + flow.b_to_a.rst_count}"
        )

if __name__ == "__main__":
    main()
