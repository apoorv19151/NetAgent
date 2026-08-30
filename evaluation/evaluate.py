from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.advanced import select_advanced_flows, verify_analysis
from agent.analyzer import select_baseline_flows
from netagent.flows import aggregate_flows
from netagent.parser import parse_pcap

PROTOCOL_NAMES = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "58": "ICMPv6",
}

def summarize_pcap(path: str) -> None:
    start = time.perf_counter()
    packets = parse_pcap(path)
    flows = aggregate_flows(packets)
    elapsed = time.perf_counter() - start
    protocols: dict[str, int] = {}

    for packet in packets:
        protocols[packet.protocol] = protocols.get(packet.protocol, 0) + 1

    print("=== NetAgent PCAP Summary ===")
    print()
    print(f"PCAP:      {path}")
    print(f"Packets:   {len(packets)}")
    print(f"Flows:     {len(flows)}")
    print(f"Runtime:   {elapsed:.6f}s")
    print()
    print("Protocols:")

    for protocol, count in sorted(protocols.items()):
        name = PROTOCOL_NAMES.get(protocol, f"protocol-{protocol}")
        print(f"  {name}: {count}")

def load_cases(path: str) -> list[dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as f:
        data = json.load(f)

    return data["cases"]

def selection_recall(
    selected: list[dict[str, Any]],
    expected_flow_ids: list[str],
) -> float:
    if not expected_flow_ids:
        return 1.0

    selected_ids = {flow["flow_id"] for flow in selected}
    expected_ids = set(expected_flow_ids)

    return len(selected_ids & expected_ids) / len(expected_ids)

def unsupported_claim_guard_passed(
    selected: list[dict[str, Any]],
    expected_terms: list[str],
) -> bool:
    if not expected_terms:
        return True

    analysis = {"summary": " ".join(expected_terms)}
    verification = verify_analysis(analysis, selected)

    return not verification["passed"]

def evaluate_cases(cases_path: str) -> dict[str, Any]:
    cases = load_cases(cases_path)
    rows = []

    for case in cases:
        evidence = case["evidence"]
        expected_flow_ids = case["security_relevant_flow_ids"]
        baseline_selected = select_baseline_flows(evidence, limit=case["limit"])
        advanced_selected = select_advanced_flows(evidence, limit=case["limit"])
        baseline_recall = selection_recall(
            baseline_selected,
            expected_flow_ids,
        )
        advanced_recall = selection_recall(
            advanced_selected,
            expected_flow_ids,
        )
        guard_passed = unsupported_claim_guard_passed(
            advanced_selected,
            case.get("unsupported_claim_terms", []),
        )

        rows.append(
            {
                "case_id": case["case_id"],
                "description": case["description"],
                "relevant_flow_count": len(expected_flow_ids),
                "baseline_recall": baseline_recall,
                "advanced_recall": advanced_recall,
                "unsupported_claim_guard_passed": guard_passed,
            }
        )

    case_count = len(rows)
    baseline_hits = sum(
        1 for row in rows if row["baseline_recall"] == 1.0
    )
    advanced_hits = sum(
        1 for row in rows if row["advanced_recall"] == 1.0
    )
    guard_hits = sum(
        1 for row in rows if row["unsupported_claim_guard_passed"]
    )
    baseline_average = sum(row["baseline_recall"] for row in rows) / len(rows)
    advanced_average = sum(row["advanced_recall"] for row in rows) / len(rows)
    guard_rate = guard_hits / len(rows)

    return {
        "cases": rows,
        "summary": {
            "case_count": case_count,
            "primary_metric": (
                "Selection recall for labeled security-relevant flows"
            ),
            "baseline_cases_with_full_recall": baseline_hits,
            "advanced_cases_with_full_recall": advanced_hits,
            "unsupported_claim_guard_passes": guard_hits,
            "baseline_average": baseline_average,
            "advanced_average": advanced_average,
            "change": advanced_average - baseline_average,
            "unsupported_claim_guard_rate": guard_rate,
        },
    }

def print_evaluation(result: dict[str, Any]) -> None:
    summary = result["summary"]

    print("=== NetAgent Starter Evaluation ===")
    print()
    print(
        "These are small labeled fixtures for regression testing the "
        "triage logic. Replace or extend them with generated PCAP-derived "
        "cases for the final benchmark."
    )
    print()
    print("| Check | Simple baseline | Agent solution | Why it matters |")
    print("|---|---:|---:|---|")
    print(
        "| Cases where all labeled flows were selected "
        f"(n={summary['case_count']}) | "
        f"{summary['baseline_cases_with_full_recall']}/"
        f"{summary['case_count']} | "
        f"{summary['advanced_cases_with_full_recall']}/"
        f"{summary['case_count']} | "
        "Shows whether the selector surfaces the flow an analyst labeled "
        "important. |"
    )
    print(
        "| Unsupported-claim checks passed "
        f"(n={summary['case_count']}) | "
        "Not present | "
        f"{summary['unsupported_claim_guard_passes']}/"
        f"{summary['case_count']} | "
        "Shows whether the agent catches protocol or intent claims not "
        "supported by flow evidence. |"
    )
    print()
    print("Per-case detail:")

    for row in result["cases"]:
        print(
            f"- {row['case_id']}: baseline "
            f"{row['baseline_recall']:.0%} recall, agent "
            f"{row['advanced_recall']:.0%} recall, guard "
            f"{'pass' if row['unsupported_claim_guard_passed'] else 'fail'}"
        )

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "pcap",
        nargs="?",
        help="Optional PCAP path for a deterministic packet/flow summary.",
    )
    parser.add_argument(
        "--cases",
        default="evaluation/cases/security_flow_cases.json",
        help="JSON evaluation cases for baseline-vs-agent scoring.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable evaluation JSON.",
    )
    args = parser.parse_args()

    if args.pcap:
        summarize_pcap(args.pcap)
        return

    result = evaluate_cases(args.cases)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_evaluation(result)

if __name__ == "__main__":
    main()
