import json
import os
import sys
import time
from pathlib import Path

from agent.analyzer import (
    MODEL_RATIONALE,
    SYSTEM_PROMPT,
    USER_PROMPT_TEMPLATE,
    analyze_evidence,
    select_baseline_flows,
)
from agent.trajectory import write_trajectory
from netagent.evidence import flows_to_evidence
from netagent.flows import aggregate_flows
from netagent.parser import parse_pcap

def next_trajectory_path() -> str:
    trajectory_dir = Path("trajectories")
    trajectory_dir.mkdir(parents=True, exist_ok=True)

    existing_numbers = []

    for path in trajectory_dir.glob("baseline_run_*.jsonl"):
        try:
            number = int(path.stem.split("_")[-1])
            existing_numbers.append(number)
        except ValueError:
            pass

    next_number = max(existing_numbers, default=0) + 1

    return str(
        trajectory_dir / f"baseline_run_{next_number:03d}.jsonl"
    )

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
            "model_rationale": MODEL_RATIONALE,
            "system_prompt": SYSTEM_PROMPT,
            "user_prompt_template": USER_PROMPT_TEMPLATE,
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

    trajectory_path = next_trajectory_path()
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
