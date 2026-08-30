# Reproduction Guide

This guide starts from a clean clone and reproduces the current NetAgent
baseline, agent, evaluation, and validation workflow.

## Requirements

- Python 3.12
- `pip`
- Optional: `GROQ_API_KEY` for LLM baseline and advanced-agent runs
- Optional: `tshark` for independent manual PCAP validation

## Setup

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
```

Expected dependency versions are declared in `pyproject.toml`. A fully pinned
snapshot is available in `requirements.txt`.

## Run Tests

```bash
.venv/bin/python -m pytest -q
```

Expected result:

```text
33 passed
```

Scapy may emit a cryptography deprecation warning. It does not affect the
current tests or evaluation.

## Summarize A PCAP

```bash
.venv/bin/python evaluation/evaluate.py data/real/mac_small.pcap
```

Expected output:

```text
=== NetAgent PCAP Summary ===

PCAP:      data/real/mac_small.pcap
Packets:   709
Flows:     60
Protocols:
  UDP: 95
  ICMPv6: 14
  TCP: 600
```

Runtime on the current development machine is about 0.08 seconds for this
capture.

## Run The Baseline

The simple-prompt baseline sends the 10 highest-byte flows to the LLM once. It
does not use adaptive selection, a verification pass, or a human escalation
checkpoint.

```bash
export GROQ_API_KEY="..."
.venv/bin/python -m baseline.run data/real/mac_small.pcap
```

Expected output is JSON with:

- `mode: "baseline"`
- `total_packets`
- `total_flows`
- `analyzed_flows`
- `selected_flow_ids`
- `trajectory`
- `analysis`

The trajectory is written under `trajectories/baseline_run_*.jsonl`.

## Run The Agent Solution

The agent solution uses risk-weighted selection over the same maximum of 10
flows as the baseline, LLM analysis, a deterministic known-term guardrail, and
a human checkpoint.

```bash
export GROQ_API_KEY="..."
.venv/bin/python -m agent.advanced data/real/mac_small.pcap
```

Expected output is JSON with:

- `mode: "advanced"`
- `selected_flow_ids`
- `verification`
- `analysis`
- `human_checkpoint`
- `trajectory`

The trajectory is written under `trajectories/advanced_run_*.jsonl`.

Each baseline or agent run makes one LLM request over at most 10 selected flows.
The default model is `openai/gpt-oss-120b`; set `GROQ_MODEL` to override it.
Provider pricing changes over time, so NetAgent does not state a fixed cost;
its trajectories record the model, prompt, evidence, and runtime needed to
reproduce a run.

## Compare Baseline And Agent Runs

Baseline and advanced runs already save JSONL trajectories, so redirecting
stdout to a separate `.json` file is optional. Use the comparison helper to
compare the latest saved runs:

```bash
.venv/bin/python evaluation/compare_runs.py
```

To compare specific trajectories:

```bash
.venv/bin/python evaluation/compare_runs.py \
  --baseline trajectories/baseline_run_001.jsonl \
  --advanced trajectories/advanced_run_001.jsonl
```

For machine-readable output:

```bash
.venv/bin/python evaluation/compare_runs.py --json
```

`EVALUATION.md` summarizes the comparison method and the latest real-capture
run in a format suitable for the submission package.

## Run Baseline-Vs-Agent Evaluation

Generate the controlled synthetic PCAP benchmark:

```bash
.venv/bin/python tools/generate_eval_pcaps.py
```

Then evaluate the baseline selector and advanced selector on the generated
cases. The output also includes deterministic known-term verifier regression
checks; those checks deliberately inject forbidden terms and do not call an
LLM:

```bash
.venv/bin/python evaluation/evaluate.py --cases evaluation/cases/generated_security_flow_cases.json
```

The generated PCAP files cover controlled edge cases such as SYN without
response, RST without context, UDP/443 ambiguity, one-way UDP, short bursty TCP,
a clean large download, repeated SYN probes, FIN/RST teardown, and IPv6 TCP/UDP
variants. Use the real capture separately as a scale and messiness check.

For machine-readable output:

```bash
.venv/bin/python evaluation/evaluate.py \
  --cases evaluation/cases/generated_security_flow_cases.json \
  --json
```

## Add New Edge-Case PCAPs

Place generated captures under `data/generated/` or another `data/` subfolder.
PCAP files are ignored by default so private or bulky captures are not
accidentally committed.

The source archive intentionally excludes PCAP files and trajectory logs.
Generate the synthetic PCAPs with the command above, and submit the separately
created trajectory archive alongside the source archive when attachments are
allowed.

For each useful capture, add a case to
`evaluation/cases/security_flow_cases.json` with:

- `case_id`: stable identifier.
- `description`: what the case is testing.
- `limit`: how many flows each system may select.
- `security_relevant_flow_ids`: labeled flows that should be selected.
- `unsupported_claim_terms`: terms the verifier should reject if an LLM uses
  them without decoded evidence.
- `evidence`: flow evidence dictionaries.

Use this command to inspect a generated PCAP and identify candidate flows:

```bash
.venv/bin/python tools/inspect_pcap.py data/generated/example.pcap
```
