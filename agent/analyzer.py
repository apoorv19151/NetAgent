import json
import os

from groq import Groq

SYSTEM_PROMPT = """
You are NetAgent, a network security analysis assistant.

Analyze only the network evidence provided to you.

Important rules:
1. Treat packet statistics and TCP flags as observed evidence.
2. Do not invent packets, endpoints, or events.
3. Distinguish observations from interpretations.
4. Do not claim that a connection failed merely because SYN-ACK
   packets are absent from the capture.
5. Identify the most important security-relevant behavior.
6. Return valid JSON matching the requested structure.
7. Do not infer application protocols such as TLS, HTTPS, DNS, etc.
unless the supplied evidence explicitly identifies them.
8. Do not call behavior malicious solely because it is unusual.
Use language such as "anomalous", "potentially suspicious", or
"requires investigation" when malicious intent is not established.
9. Every security-relevant claim must be traceable to fields in the
supplied evidence.
""".strip()

USER_PROMPT_TEMPLATE = """
Analyze these network flow evidence objects:

{evidence_json}
""".strip()

MODEL_RATIONALE = (
    "openai/gpt-oss-120b is used as the default because it supports JSON "
    "output for structured analysis while keeping the workflow reproducible "
    "through a pinned model name. Set GROQ_MODEL to compare another model."
)

def build_user_prompt(evidence: list[dict]) -> str:
    return USER_PROMPT_TEMPLATE.format(
        evidence_json=json.dumps(evidence, indent=2),
    )

def build_messages(evidence: list[dict]) -> list[dict[str, str]]:
    return [
        {
            "role": "system",
            "content": SYSTEM_PROMPT,
        },
        {
            "role": "user",
            "content": build_user_prompt(evidence),
        },
    ]

def analyze_evidence(evidence: list[dict]) -> dict:
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        raise RuntimeError("GROQ_API_KEY is not set")

    model = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

    client = Groq(api_key=api_key)

    response = client.chat.completions.create(
        model=model,
        messages=build_messages(evidence),
        response_format={"type": "json_object"},
    )

    content = response.choices[0].message.content

    if not content:
        raise RuntimeError("LLM returned an empty response")

    return json.loads(content)

def select_baseline_flows(evidence: list[dict], limit: int = 10) -> list[dict]:
    return sorted(
        evidence,
        key=lambda flow: (-flow["total_bytes"], flow["flow_id"]),
    )[:limit]

def main() -> None:
    from netagent.evidence import flows_to_evidence
    from netagent.flows import aggregate_flows
    from netagent.parser import parse_pcap

    import sys

    if len(sys.argv) != 2:
        print("Usage: python agent/analyzer.py <pcap>")
        raise SystemExit(1)

    packets = parse_pcap(sys.argv[1])
    flows = aggregate_flows(packets)
    evidence = flows_to_evidence(flows)

    selected = select_baseline_flows(evidence)

    print(f"Total flows: {len(evidence)}")
    print(f"Baseline flows analyzed: {len(selected)}")

    result = analyze_evidence(selected)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
