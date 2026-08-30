import json
import os
import sys
import time

from agent.analyzer import analyze_evidence, select_baseline_flows
from agent.trajectory import write_trajectory
from netagent.evidence import flows_to_evidence
from netagent.flows import aggregate_flows
from netagent.parser import parse_pcap

def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python -m baseline.run <pcap>")
        raise SystemExit(1)

    path = sys.argv[1]

    start = time.perf_counter()

    trajectory = [
        {
            "step": "input",
            "mode": "baseline",
            "pcap": path,
        }
    ]

    packets = parse_pcap(path)

    trajectory.append(
        {
            "step": "parse",
            "total_packets": len(packets),
        }
    )

    flows = aggregate_flows(packets)

    trajectory.append(
        {
            "step": "aggregate",
            "total_flows": len(flows),
        }
    )

    evidence = flows_to_evidence(flows)

    trajectory.append(
        {
            "step": "evidence",
            "total_evidence_objects": len(evidence),
        }
    )

    selected = select_baseline_flows(evidence, limit=10)

    selected_flow_ids = [
        flow["flow_id"] for flow in selected
    ]

    trajectory.append(
        {
            "step": "selection",
            "strategy": "top_total_bytes",
            "limit": 10,
            "selected_flow_ids": selected_flow_ids,
        }
    )

    trajectory.append(
        {
            "step": "llm_input",
            "model": os.getenv(
                "GROQ_MODEL",
                "openai/gpt-oss-120b",
            ),
            "flows_analyzed": len(selected),
            "evidence": selected,
        }
    )

    result = analyze_evidence(selected)

    trajectory.append(
        {
            "step": "llm_output",
            "analysis": result,
        }
    )

    elapsed = time.perf_counter() - start

    trajectory.append(
        {
            "step": "complete",
            "runtime_seconds": elapsed,
        }
    )

    trajectory_path = "trajectories/baseline_run_001.jsonl"
    write_trajectory(trajectory_path, trajectory)

    output = {
        "mode": "baseline",
        "pcap": path,
        "total_packets": len(packets),
        "total_flows": len(flows),
        "analyzed_flows": len(selected),
        "selected_flow_ids": selected_flow_ids,
        "runtime_seconds": elapsed,
        "trajectory": trajectory_path,
        "analysis": result,
    }

    print(json.dumps(output, indent=2))

if __name__ == "__main__":
    main()
