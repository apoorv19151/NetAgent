# NetAgent

NetAgent is an evidence-grounded network triage assistant for packet captures.
It helps a security analyst quickly identify which flows in an unfamiliar PCAP
deserve attention while avoiding the most common failure mode of generic LLM
summaries: confident claims about protocols, intent, or compromise that are not
supported by the packet evidence.

## Problem And User

The intended user is a security analyst or incident responder who receives an
unfamiliar PCAP during triage. Their immediate question is not "write a perfect
forensic report." It is: "which flows should I inspect first, and what can I
say from the evidence alone?"

The bottleneck is manual flow-by-flow inspection. A small capture can contain
dozens of flows, many of which are ordinary established sessions or background
traffic. The analyst has to inspect endpoints, ports, protocols, byte counts,
timing, directionality, and TCP flags while staying careful about uncertainty.
Generic LLM summaries can speed up writing, but they often overreach by naming
application protocols from port numbers or labeling behavior malicious without
enough evidence.

Solving this matters because triage quality depends on both speed and restraint.
A useful agent should surface suspicious or ambiguous flows quickly, preserve
traceability back to observed packet evidence, and leave consequential
judgments to a qualified human reviewer.

## Solution

NetAgent parses PCAP files into immutable packet observations, aggregates them
into bidirectional flows, converts those flows into structured evidence, and
then compares two approaches:

- The simple-prompt baseline sends a deterministic top-by-bytes subset of flows
  to the LLM once, with no adaptive selection, verification pass, or human
  escalation checkpoint.
- The agent solution uses risk-weighted flow selection, asks the LLM to analyze
  the same maximum of 10 flows as the baseline, applies a deterministic
  guardrail for a defined list of unsupported protocol and intent terms, and
  adds a human checkpoint before any output can be escalated from suspicious
  to malicious.

The design is intentionally narrow. NetAgent does not decode payloads or infer
application protocols. It treats packet counts, byte counts, endpoints, timing,
directions, and TCP flags as observed evidence, then separates observations
from interpretations.

## What Improved

The baseline is reproducible but misses low-volume security-relevant flows when
large ordinary sessions dominate byte volume. The agent addresses that by
prioritizing flows with signals such as SYN without SYN-ACK, resets, one-way
traffic, short high-packet flows, and UDP on port 443.

The second improvement is a deliberately narrow verification guardrail. If the
LLM output uses a known unsupported term such as HTTPS, DNS, QUIC, malicious,
attack, or compromise from evidence that only contains flow statistics,
NetAgent flags the term and sanitizes the final output. It does not claim to
validate arbitrary numeric or flow-specific statements.

The measured selector comparison uses generated edge-case PCAPs and labeled
expected flows. The known-term verifier checks are reported separately from
LLM-output quality, so the evaluation does not overstate what it measures.

The recommended benchmark strategy is controlled synthetic PCAPs plus one real
capture. Synthetic PCAPs make edge cases reproducible and labelable; the real
capture shows the workflow still runs on messy traffic at realistic scale.

## Repository Map

- `src/netagent/parser.py`: PCAP to packet observations.
- `src/netagent/flows.py`: bidirectional flow aggregation and TCP flag counts.
- `src/netagent/evidence.py`: stable evidence dictionaries for downstream
  analysis.
- `baseline/run.py`: deterministic top-by-bytes LLM baseline with trajectory
  capture.
- `agent/advanced.py`: risk-weighted agent selection, claim verification, and
  human checkpoint.
- `evaluation/evaluate.py`: PCAP summary mode and baseline-vs-agent evaluation.
- `evaluation/compare_runs.py`: compares saved baseline and advanced
  trajectories.
- `EVALUATION.md`: current comparison method, metrics, and real-capture run
  notes.
- `evaluation/cases/security_flow_cases.json`: starter labeled evaluation set.
- `tools/generate_eval_pcaps.py`: reproducible synthetic PCAP generator for
  controlled edge-case evaluation.
- `evaluation/validation/README.md`: real PCAP validation against `tshark`.
- `CHANGELOG.md`: improvement changelog with evidence and decisions.
- `REPRODUCTION.md`: clean-environment setup and exact commands.

## Quick Start

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m pytest -q
.venv/bin/python tools/generate_eval_pcaps.py
.venv/bin/python evaluation/evaluate.py --cases evaluation/cases/generated_security_flow_cases.json
```

To summarize a PCAP without an LLM call:

```bash
.venv/bin/python evaluation/evaluate.py data/real/mac_small.pcap
```

To run the LLM baseline or advanced agent, set `GROQ_API_KEY` first:

```bash
export GROQ_API_KEY="..."
.venv/bin/python -m baseline.run data/real/mac_small.pcap
.venv/bin/python -m agent.advanced data/real/mac_small.pcap
```

## Current Scope

NetAgent currently supports IPv4, IPv6, TCP, UDP, ICMP, and ICMPv6 flow-level
triage. It does not inspect packet payloads, decrypt traffic, identify
applications from ports, or make autonomous security decisions. Those limits
are deliberate because the project's core promise is evidence-grounded triage,
not speculative attribution.

## Main Insight

The most valuable agent behavior here is not sounding more certain. It is
knowing when the evidence is too thin. For network triage, a smaller answer that
faithfully names the observed facts is often more useful than a polished report
that quietly invents protocol or intent.
