import sys
import time

from netagent.flows import aggregate_flows
from netagent.parser import parse_pcap

PROTOCOL_NAMES = {
    6: "TCP",
    17: "UDP",
    58: "ICMPv6",
}

def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python evaluation/evaluate.py <pcap>")
        raise SystemExit(1)

    path = sys.argv[1]

    start = time.perf_counter()

    packets = parse_pcap(path)
    flows = aggregate_flows(packets)

    elapsed = time.perf_counter() - start

    protocols: dict[int, int] = {}

    for packet in packets:
        protocols[packet.protocol] = protocols.get(packet.protocol, 0) + 1

    print("=== NetAgent Baseline Evaluation ===")
    print()
    print(f"PCAP:      {path}")
    print(f"Packets:   {len(packets)}")
    print(f"Flows:     {len(flows)}")
    print(f"Runtime:   {elapsed:.6f}s")
    print()
    print("Protocols:")

    for protocol, count in sorted(protocols.items()):
        name = PROTOCOL_NAMES.get(int(protocol), f"protocol-{protocol}")
        print(f"  {name}: {count}")

if __name__ == "__main__":
    main()
