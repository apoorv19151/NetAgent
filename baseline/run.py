import json
import sys
import time

from agent.analyzer import analyze_evidence, select_baseline_flows
from netagent.evidence import flows_to_evidence
from netagent.flows import aggregate_flows
from netagent.parser import parse_pcap

def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python baseline/run.py <pcap>")
        raise SystemExit(1)

    path = sys.argv[1]

    start = time.perf_counter()

    packets = parse_pcap(path)
    flows = aggregate_flows(packets)
    evidence = flows_to_evidence(flows)

    selected = select_baseline_flows(evidence, limit=10)

    result = analyze_evidence(selected)

    elapsed = time.perf_counter() - start

    output = {
        "mode": "baseline",
        "pcap": path,
        "total_packets": len(packets),
        "total_flows": len(flows),
        "analyzed_flows": len(selected),
        "selected_flow_ids": [
            flow["flow_id"] for flow in selected
        ],
        "runtime_seconds": elapsed,
        "analysis": result,
    }

    print(json.dumps(output, indent=2))

if __name__ == "__main__":
    main()
