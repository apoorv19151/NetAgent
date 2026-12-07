import argparse
import json
from pathlib import Path

from agent.advanced import select_advanced_flows
from agent.analyzer import analyze_evidence, select_baseline_flows
from netagent.evidence import flows_to_evidence
from netagent.flows import aggregate_flows
from netagent.parser import parse_pcap

FLOW_LIMIT = 10

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path, help="Path to a packet capture")
    parser.add_argument(
        "--mode",
        choices=("baseline", "advanced", "both"),
        default="both",
        help="Which flow ranking to run (default: both)",
    )
    args = parser.parse_args()

    if not args.pcap.is_file():
        parser.error(f"capture file does not exist: {args.pcap}")

    packets = parse_pcap(args.pcap)
    evidence = flows_to_evidence(aggregate_flows(packets))
    if not evidence:
        parser.error("the capture contains no flows NetAgent can analyze")

    selectors = {
        "baseline": select_baseline_flows,
        "advanced": select_advanced_flows,
    }

    modes = tuple(selectors) if args.mode == "both" else (args.mode,)

    results = {}
    for name in modes:
        selected = selectors[name](evidence, limit=FLOW_LIMIT)
        results[name] = {
            "selected_flow_ids": [flow["flow_id"] for flow in selected],
            "analysis": analyze_evidence(selected),
        }

    print(json.dumps({
        "pcap": str(args.pcap),
        "total_flows": len(evidence),
        "flow_limit": FLOW_LIMIT,
        **results,
    }, indent=2))

if __name__ == "__main__":
    main()
