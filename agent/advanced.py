from __future__ import annotations

import copy
import re
from typing import Any

from agent.analyzer import analyze_evidence

APPLICATION_PROTOCOL_TERMS = {
    "https": "port 443",
    "http": "web-like",
    "tls": "encrypted-session-like",
    "dns over https": "UDP on port 443",
    "doh": "UDP on port 443",
    "dns": "name-resolution-like",
    "quic": "UDP on port 443",
}

INTENT_TERMS = {
    "malicious": "suspicious pending human review",
    "attack": "activity requiring investigation",
    "attacker": "source requiring investigation",
    "compromise": "possible compromise indicator",
}

def flow_priority(flow: dict[str, Any]) -> tuple[int, int, str]:
    score = 0
    a_to_b = flow["a_to_b"]
    b_to_a = flow["b_to_a"]
    total_syn = a_to_b["syn_count"] + b_to_a["syn_count"]
    total_syn_ack = a_to_b["syn_ack_count"] + b_to_a["syn_ack_count"]
    total_rst = a_to_b["rst_count"] + b_to_a["rst_count"]
    total_fin = a_to_b["fin_count"] + b_to_a["fin_count"]

    if total_syn > 0 and total_syn_ack == 0:
        score += 40

    if total_rst > 0:
        score += 25

    if total_fin > 0 and total_rst > 0:
        score += 20

    if a_to_b["packet_count"] == 0 or b_to_a["packet_count"] == 0:
        score += 15

    if flow["protocol"] == "17" and (
        flow["endpoint_a"]["port"] == 443 or flow["endpoint_b"]["port"] == 443
    ):
        score += 15

    if flow["duration"] < 1 and flow["total_packets"] >= 20:
        score += 10

    return (-score, -flow["total_bytes"], flow["flow_id"])

def select_advanced_flows(
    evidence: list[dict[str, Any]],
    limit: int = 10,
) -> list[dict[str, Any]]:
    return sorted(evidence, key=flow_priority)[:limit]

def _strings_from_json(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]

    if isinstance(value, dict):
        strings = []
        for item in value.values():
            strings.extend(_strings_from_json(item))
        return strings

    if isinstance(value, list):
        strings = []
        for item in value:
            strings.extend(_strings_from_json(item))
        return strings

    return []

def verify_analysis(
    analysis: dict[str, Any],
    evidence: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Deterministic, rule-based guardrail that validates LLM-generated
    analysis against predefined rules.

    Detects unsupported application protocol and intent claims using
    keyword matching, and identifies referenced flow IDs in the evidence.
    """

    flow_ids = {flow["flow_id"] for flow in evidence}
    text = "\n".join(_strings_from_json(analysis)).lower()
    unsupported_claims = []

    for term in APPLICATION_PROTOCOL_TERMS:
        if term in text:
            unsupported_claims.append(
                {
                    "type": "unsupported_application_protocol",
                    "term": term,
                    "reason": (
                        "The evidence contains IPs, ports, protocols, timing, "
                        "byte counts, and TCP flags, but no decoded "
                        "application protocol."
                    ),
                }
            )

    for term in INTENT_TERMS:
        if term in text:
            unsupported_claims.append(
                {
                    "type": "unsupported_intent",
                    "term": term,
                    "reason": (
                        "Intent cannot be established from the supplied flow "
                        "statistics alone."
                    ),
                }
            )

    referenced_flow_ids = {
        token
        for token in re.split(r"[\s,.;:(){}\[\]\"']+", text)
        if token in flow_ids
    }

    return {
        "passed": not unsupported_claims,
        "unsupported_claims": unsupported_claims,
        "referenced_flow_ids": sorted(referenced_flow_ids),
        "evidence_flow_ids": sorted(flow_ids),
    }

def _replace_case_insensitive(text: str, term: str, replacement: str) -> str:
    lowered = text.lower()
    index = lowered.find(term)

    while index != -1:
        text = text[:index] + replacement + text[index + len(term):]
        lowered = text.lower()
        index = lowered.find(term, index + len(replacement))

    return text

def sanitize_analysis(value: Any) -> Any:
    if isinstance(value, str):
        sanitized = value

        replacements = {
            **APPLICATION_PROTOCOL_TERMS,
            **INTENT_TERMS,
        }

        for term, replacement in sorted(
            replacements.items(),
            key=lambda item: len(item[0]),
            reverse=True,
        ):
            sanitized = _replace_case_insensitive(
                sanitized,
                term,
                replacement,
            )

        return sanitized

    if isinstance(value, dict):
        return {
            key: sanitize_analysis(item)
            for key, item in value.items()
        }

    if isinstance(value, list):
        return [sanitize_analysis(item) for item in value]

    return value

def apply_human_checkpoint(analysis: dict[str, Any]) -> dict[str, Any]:
    checked = copy.deepcopy(analysis)
    checked["human_checkpoint"] = {
        "required_before_malicious_label": True,
        "decision": (
            "Automated output may label flows suspicious or anomalous. A "
            "qualified human reviewer must approve any escalation to malicious."
        ),
    }
    return checked

def analyze_with_verification(evidence: list[dict[str, Any]]) -> dict[str, Any]:
    draft = analyze_evidence(evidence)
    verification = verify_analysis(draft, evidence)
    final = draft if verification["passed"] else sanitize_analysis(draft)
    final = apply_human_checkpoint(final)

    return {
        "draft": draft,
        "verification": verification,
        "final": final,
    }
