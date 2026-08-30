from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]

def latest_trajectory(pattern: str) -> Path:
    matches = sorted(Path("trajectories").glob(pattern))

    if not matches:
        raise FileNotFoundError(
            f"No trajectory files found for trajectories/{pattern}"
        )

    return matches[-1]

def missing_trajectory_help(error: FileNotFoundError) -> str:
    message = str(error)

    if "advanced_run_" in message:
        return (
            f"{message}\n"
            "Run this first:\n"
            ".venv/bin/python -m agent.advanced data/real/mac_capture.pcap"
        )

    if "baseline_run_" in message:
        return (
            f"{message}\n"
            "Run this first:\n"
            ".venv/bin/python -m baseline.run data/real/mac_capture.pcap"
        )

    return message

def step(records: list[dict[str, Any]], name: str) -> dict[str, Any]:
    for record in records:
        if record.get("step") == name:
            return record

    return {}

def summarize(path: Path) -> dict[str, Any]:
    records = read_jsonl(path)
    input_step = step(records, "input")
    parse_step = step(records, "parse")
    aggregate_step = step(records, "aggregate")
    selection_step = step(records, "selection")
    llm_input_step = step(records, "llm_input")
    complete_step = step(records, "complete")
    verification_step = step(records, "verification")
    human_checkpoint_step = step(records, "human_checkpoint")

    return {
        "path": str(path),
        "mode": input_step.get("mode", "unknown"),
        "pcap": input_step.get("pcap", "unknown"),
        "total_packets": parse_step.get("total_packets"),
        "total_flows": aggregate_step.get("total_flows"),
        "strategy": selection_step.get("strategy"),
        "limit": selection_step.get("limit"),
        "selected_flow_ids": selection_step.get("selected_flow_ids", []),
        "flows_analyzed": llm_input_step.get("flows_analyzed"),
        "runtime_seconds": complete_step.get("runtime_seconds"),
        "verification": verification_step.get("result"),
        "human_checkpoint": bool(human_checkpoint_step),
    }

def format_seconds(value: float | None) -> str:
    if value is None:
        return "unknown"

    return f"{value:.3f}s"

def print_comparison(baseline: dict[str, Any], advanced: dict[str, Any]) -> None:
    baseline_ids = set(baseline["selected_flow_ids"])
    advanced_ids = set(advanced["selected_flow_ids"])
    overlap = sorted(baseline_ids & advanced_ids)
    advanced_only = sorted(advanced_ids - baseline_ids)
    baseline_only = sorted(baseline_ids - advanced_ids)
    verification = advanced.get("verification") or {}
    unsupported_count = len(verification.get("unsupported_claims", []))
    guardrail_status = (
        "clean"
        if verification.get("passed") is True
        else f"triggered ({unsupported_count} unsupported claims)"
        if verification
        else "missing"
    )

    print("=== NetAgent Run Comparison ===")
    print()
    print(f"Baseline trajectory: {baseline['path']}")
    print(f"Advanced trajectory: {advanced['path']}")
    print()
    print("| Field | Baseline | Advanced |")
    print("|---|---:|---:|")
    print(f"| PCAP | {baseline['pcap']} | {advanced['pcap']} |")
    print(f"| Packets parsed | {baseline['total_packets']} | {advanced['total_packets']} |")
    print(f"| Flows found | {baseline['total_flows']} | {advanced['total_flows']} |")
    print(f"| Selection strategy | {baseline['strategy']} | {advanced['strategy']} |")
    print(f"| Selection limit | {baseline['limit']} | {advanced['limit']} |")
    print(f"| Flows analyzed | {baseline['flows_analyzed']} | {advanced['flows_analyzed']} |")
    print(
        "| Runtime | "
        f"{format_seconds(baseline['runtime_seconds'])} | "
        f"{format_seconds(advanced['runtime_seconds'])} |"
    )
    print(
        "| Draft guardrail | Not present | "
        f"{guardrail_status} |"
    )
    print(
        "| Human checkpoint | Not present | "
        f"{'present' if advanced['human_checkpoint'] else 'missing'} |"
    )
    print()
    print("Selected flow overlap:")
    print(f"- Shared: {', '.join(overlap) if overlap else 'none'}")
    print(
        "- Advanced only: "
        f"{', '.join(advanced_only) if advanced_only else 'none'}"
    )
    print(
        "- Baseline only: "
        f"{', '.join(baseline_only) if baseline_only else 'none'}"
    )

    if verification:
        unsupported = verification.get("unsupported_claims", [])
        print()
        print("Advanced verification:")
        print(f"- Draft guardrail: {guardrail_status}")
        print(f"- Unsupported claims: {len(unsupported)}")

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--baseline",
        help="Baseline JSONL trajectory. Defaults to latest baseline run.",
    )
    parser.add_argument(
        "--advanced",
        help="Advanced JSONL trajectory. Defaults to latest advanced run.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable comparison JSON.",
    )
    args = parser.parse_args()

    try:
        baseline_path = (
            Path(args.baseline)
            if args.baseline
            else latest_trajectory("baseline_run_*.jsonl")
        )
        advanced_path = (
            Path(args.advanced)
            if args.advanced
            else latest_trajectory("advanced_run_*.jsonl")
        )
    except FileNotFoundError as error:
        print(missing_trajectory_help(error), file=sys.stderr)
        raise SystemExit(1)
    baseline = summarize(baseline_path)
    advanced = summarize(advanced_path)

    if args.json:
        print(
            json.dumps(
                {
                    "baseline": baseline,
                    "advanced": advanced,
                },
                indent=2,
            )
        )
    else:
        print_comparison(baseline, advanced)

if __name__ == "__main__":
    main()
