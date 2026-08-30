# Evaluation Report

This report explains how NetAgent compares the simple baseline and the advanced
agent. It intentionally separates current run evidence from final labeled
benchmark claims.

## Systems Compared

| System | Selection | LLM Call | Guardrails |
|---|---|---|---|
| Simple baseline | Top 10 flows by total bytes, deterministic tie-break by `flow_id` | One prompt over selected structured evidence | None beyond the shared prompt instructions |
| Advanced agent | Top 10 flows by transparent triage score | One prompt over selected structured evidence | Deterministic known-term guardrail and human escalation checkpoint |

Both systems receive structured flow evidence derived from the same parser and
flow aggregator. Neither system receives packet payloads or decoded application
protocols.

## Metrics For Final Benchmark

Use these metrics once the generated edge-case PCAPs are labeled:

| Metric | Definition | Why It Matters |
|---|---|---|
| Security-relevant flow recall | Percentage of analyst-labeled important flows selected for LLM review | Tests whether the agent looks at the right evidence before summarizing |
| Known-term verifier checks | Deliberately inject unsupported protocol or intent terms and confirm the deterministic guardrail rejects them | Regression-tests the defined guardrail rules; it is not an LLM-output-quality metric |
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
| Known-term verifier checks passed (n=10) | Not present | 10/10 | Each check injects unsupported terms into a test analysis and confirms the deterministic guardrail rejects them |

These cases are synthetic by design. That makes the expected flow labels
auditable and reproducible. The real capture below is used separately to show
the pipeline runs on messy traffic at larger scale.

## Real-Capture Smoke Test

The latest local run used `data/real/mac_capture.pcap`.

| Field | Simple baseline | Advanced agent |
|---|---:|---:|
| Packets parsed | 259,552 | 259,552 |
| Flows found | 224 | 224 |
| Selection strategy | `top_total_bytes` | `risk_weighted_flags_udp443_one_way` |
| Flows analyzed | 10 | 12 (historical run) |
| Runtime | 38.279s | 35.840s |
| Draft guardrail | Not present | Triggered on 2 unsupported claims |
| Human checkpoint | Not present | Present |

The saved advanced trajectory predates the final common 10-flow selection cap,
so this table is an end-to-end smoke test rather than a fair performance
comparison. New baseline and advanced runs use the same 10-flow evidence budget
and can be compared with `evaluation/compare_runs.py`.

## Interpretation

This run is useful evidence that the pipeline works end to end on a large real
capture: parse, aggregate, select, call the LLM, apply the defined guardrail,
write trajectories, and compare runs. It is not used as the labeled improvement
benchmark because it does not have ground-truth analyst labels.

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
