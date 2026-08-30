# Evaluation Report

This report explains how NetAgent compares the simple baseline and the advanced
agent. It intentionally separates current run evidence from final labeled
benchmark claims.

## Systems Compared

| System | Selection | LLM Call | Guardrails |
|---|---|---|---|
| Simple baseline | Top 10 flows by total bytes, deterministic tie-break by `flow_id` | One prompt over selected structured evidence | None beyond the shared prompt instructions |
| Advanced agent | Top 12 flows by transparent triage score | One prompt over selected structured evidence | Deterministic unsupported-claim verifier and human escalation checkpoint |

Both systems receive structured flow evidence derived from the same parser and
flow aggregator. Neither system receives packet payloads or decoded application
protocols.

## Metrics For Final Benchmark

Use these metrics once the generated edge-case PCAPs are labeled:

| Metric | Definition | Why It Matters |
|---|---|---|
| Security-relevant flow recall | Percentage of analyst-labeled important flows selected for LLM review | Tests whether the agent looks at the right evidence before summarizing |
| Unsupported protocol claims | Count of final claims such as HTTPS, DNS, QUIC, or TLS without decoded evidence | Tests the core promise: no application-protocol hallucination from ports alone |
| Unsupported intent claims | Count of final claims such as malicious, attack, attacker, or compromise without sufficient evidence | Tests whether the agent avoids overconfident security conclusions |
| Reproducibility | Same selected flow IDs and same metric result on repeated runs | Tests whether another judge can rerun the result |

## Controlled Synthetic Benchmark

The controlled benchmark is generated with:

```bash
.venv/bin/python tools/generate_eval_pcaps.py
.venv/bin/python evaluation/evaluate.py --cases evaluation/cases/generated_security_flow_cases.json
```

It currently covers ten labelable edge cases:

- SYN without response hidden behind benign bulk traffic.
- RST/ACK without enough context to infer intent.
- UDP on port 443 that must remain application-protocol ambiguous.
- One-way UDP with no observed response.
- Short bursty TCP activity.
- Clean large download that should remain useful context, not automatic risk.
- Repeated unanswered SYN probes across multiple destination ports.
- FIN/RST teardown behavior.
- IPv6 UDP/443 ambiguity.
- IPv6 TCP SYN without response.

Current generated benchmark result:

| Check | Simple baseline | Agent solution | Why It Matters |
|---|---:|---:|---|
| Cases where all labeled flows were selected (n=10) | 1/10 | 10/10 | Tests whether the selector surfaces the analyst-labeled flow before summarization |
| Unsupported-claim checks passed (n=10) | Not present | 10/10 | Tests whether the agent catches protocol or intent claims unsupported by flow evidence |

These cases are synthetic by design. That makes the expected flow labels
auditable and reproducible. The real capture below is used separately to show
the pipeline runs on messy traffic at larger scale.

## Real-Capture Run

The latest local run used `data/real/mac_capture.pcap`.

| Field | Simple baseline | Advanced agent |
|---|---:|---:|
| Packets parsed | 259,552 | 259,552 |
| Flows found | 224 | 224 |
| Selection strategy | `top_total_bytes` | `risk_weighted_flags_udp443_one_way` |
| Flows analyzed | 10 | 12 |
| Runtime | 38.279s | 35.840s |
| Draft guardrail | Not present | Triggered on 2 unsupported claims |
| Human checkpoint | Not present | Present |

The advanced agent selected a different set of flows from the byte-volume
baseline. The shared selected flows were `flow-174` and `flow-210`. The
advanced-only flows were `flow-173`, `flow-19`, `flow-219`, `flow-38`,
`flow-4`, `flow-43`, `flow-60`, `flow-64`, `flow-66`, and `flow-90`.

## Interpretation

This run is useful evidence that the pipeline works end to end on a large real
capture: parse, aggregate, select, call the LLM, verify the draft, write
trajectories, and compare runs. It is not used as the labeled improvement
benchmark because it does not yet have ground-truth analyst labels.

## Commands

```bash
export GROQ_API_KEY="..."

.venv/bin/python -m baseline.run data/real/mac_capture.pcap
.venv/bin/python -m agent.advanced data/real/mac_capture.pcap
.venv/bin/python evaluation/compare_runs.py
```

For the labeled benchmark:

```bash
.venv/bin/python tools/generate_eval_pcaps.py
.venv/bin/python evaluation/evaluate.py --cases evaluation/cases/generated_security_flow_cases.json
```
