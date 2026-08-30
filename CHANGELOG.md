# Improvement Changelog

## [2026-08-31] Decision: Use generated PCAPs for labelable edge-case evaluation

**What we did:** Added `tools/generate_eval_pcaps.py` to create controlled
synthetic PCAPs and write a matching generated evaluation file. The generated
cases cover SYN without response, RST without context, UDP/443 ambiguity,
one-way UDP, short bursty TCP, a clean large download, repeated SYN probes,
FIN/RST teardown, and IPv4/IPv6 variants.

**Why:** One real capture rarely contains every edge case needed for a fair
agent evaluation, and even when it does, labels can be ambiguous. Synthetic
captures make the expected flow labels auditable and reproducible. The large
real capture is still useful as a scale and messiness check.

**Evidence:** Running
`.venv/bin/python tools/generate_eval_pcaps.py` creates ten PCAPs under
`data/generated/` and writes
`evaluation/cases/generated_security_flow_cases.json`. Evaluating that generated
case file shows the simple baseline selects all labeled flows in 1/10 cases,
while the advanced selector selects all labeled flows in 10/10 cases. The
known-term verifier rejects deliberately injected unsupported terms in 10/10
regression checks. That check validates the deterministic rule, not LLM-output
quality.

**Decision:** Use generated PCAPs for the measured benchmark and use
`data/real/mac_capture.pcap` as real-world validation evidence. Keep the two
claims separate in the submission.

---

## [2026-08-31] Decision: Document the simple-prompt LLM baseline

**What we did:** Made the baseline definition explicit: deterministic
preprocessing converts the PCAP into flow evidence, the 10 highest-byte flows
are selected, and a single LLM prompt analyzes that evidence. The baseline does
not use adaptive selection, a verifier, or a human escalation checkpoint.

**Why:** The baseline needs to be fair, reproducible, and visibly weaker than
the advanced agent for specific reasons. It should represent a reasonable first
attempt: summarize the largest flows with a careful prompt.

**Evidence:** New trajectories now record the model name, model rationale,
system prompt, user prompt template, selected flow evidence, and LLM output.
Tests cover prompt construction and model-rationale documentation.

**Decision:** Keep the baseline as one prompt over selected structured
evidence. Do not add agentic guardrails to the baseline, because those are the
advanced agent's contribution.

---

## [2026-08-31] Decision: Use `openai/gpt-oss-120b` as the default analysis model

**What we did:** Kept `openai/gpt-oss-120b` as the default Groq-hosted model
for both baseline and advanced runs, while allowing overrides through
`GROQ_MODEL`.

**Why:** The project needs a model that can follow structured evidence, return
JSON, and run consistently through the same API for both systems. Using one
default model keeps the comparison focused on workflow changes rather than
model choice.

**Evidence:** Baseline and advanced trajectory records now include
`model_rationale`, `system_prompt`, and `user_prompt_template` so judges can see
exactly how the LLM was instructed.

**Decision:** Keep the model constant across baseline and advanced runs. Treat
selection and verification, not model swapping, as the measured agentic
improvement.

---

## [2026-08-31] Decision: Introduce risk-weighted agent flow selection

**What we did:** Added an advanced agent selector that ranks flows by
security-relevant evidence before byte volume. The selector prioritizes SYN
without SYN-ACK, resets, FIN+RST combinations, one-way traffic, UDP on port 443,
and short high-packet flows.

**Why:** The simple baseline selects top flows by total bytes. That is
reproducible, but it can miss low-volume flows that are more important during
security triage, such as failed connection attempts or ambiguous UDP/443
traffic.

**Evidence:** Added unit tests for the selector to confirm that low-volume
SYN-without-response evidence is prioritized over a larger established session.
The selector change was initially covered by 29 tests; the final suite now
passes with 33 tests. Final performance claims come from the generated
PCAP-derived benchmark, not from the small regression fixtures.

**Decision:** Keep top-by-bytes as the simple baseline and use risk-weighted
selection for the agent solution. The selection heuristic is intentionally
transparent so judges can inspect why a flow was chosen.

---

## [2026-08-31] Decision: Add verification for unsupported protocol and intent claims

**What we did:** Added a verification pass that scans LLM output for
unsupported application-protocol claims such as HTTPS, DNS, DNS over HTTPS,
QUIC, and TLS, plus unsupported intent claims such as malicious, attack,
attacker, or compromise. If unsupported claims appear, the advanced agent flags
them and sanitizes the final output to use evidence-grounded language.

**Why:** The project's core promise is not merely faster summarization. It is
safer triage. Flow evidence contains endpoints, ports, timing, byte counts,
directional packet counts, and TCP flags. It does not decode payloads or prove
intent. A useful agent should therefore catch claims that go beyond the
available evidence.

**Evidence:** The saved baseline trajectory shows the LLM referring to ordinary
port-443 traffic as HTTPS-like and naming possible DNS over HTTPS from UDP/443.
Those may be plausible, but they are not established by the supplied evidence.
New tests cover verifier detection and sanitization of unsupported
application-protocol and intent terms.

**Decision:** Keep verification as a deterministic guard around LLM output. This
is more reproducible than asking the same model to critique itself without a
clear rule.

---

## [2026-08-31] Decision: Keep the human checkpoint lightweight and explicit

**What we did:** Added a human checkpoint to the advanced-agent result and
trajectory. Automated output may call a flow suspicious, anomalous, or worth
investigation, but it must not make a final malicious label without a qualified
human review.

**Why:** The hackathon ground rules require controlled consequential actions
and qualified review for sensitive workflows. Network triage can influence
incident-response actions, so the agent should make escalation boundaries
visible.

**Evidence:** `agent/advanced.py` records the checkpoint in the final JSON and
in the JSONL trajectory. Tests confirm the checkpoint is included.

**Decision:** Keep this as an explicit review gate rather than building a large
approval UI. For the hackathon scope, the important behavior is that the agent
does not silently convert weak evidence into consequential conclusions.

---

## [2026-08-31] Learning: Do not add payload or application-protocol inference yet

**What we tried:** Considered making the advanced agent infer application
protocols from ports and flow shapes so the report would sound richer.

**Why we removed it:** That would make the output more polished but less
truthful. The current parser does not decode payloads, TLS handshakes, DNS
messages, HTTP headers, or QUIC frames. Inferring those labels from ports would
directly recreate the hallucination failure mode the project is trying to
avoid.

**Evidence:** The verifier and evaluation cases now treat unsupported
application-protocol claims as a failure condition. UDP on port 443 is surfaced
as ambiguous rather than labeled QUIC, DNS over HTTPS, or HTTPS.

**Decision:** Defer payload decoding and application identification until the
evidence layer can support it directly. For this submission, the hot take is
that a reliable network agent should often say less, with better traceability.

---

## [2026-08-30] Decision: Establish deterministic LLM baseline

**What we did:** Added a baseline network-analysis agent that converts
aggregated flow evidence into structured JSON and sends a bounded,
deterministically selected subset to the LLM.

**Selection:** The baseline analyzes the 10 flows with the highest total
observed bytes, with `flow_id` used as a deterministic tie-breaker.

**Why:** Sending all 60 flows exceeded the available Groq request budget.
The baseline therefore uses a reproducible bounded selection strategy.

**Evidence:** The real PCAP contains 60 flows from 709 parsed packets.
The baseline successfully analyzed 10 selected flows using
`openai/gpt-oss-120b`.

**Decision:** Keep selection deterministic for the baseline. Adaptive
investigation and prioritization are reserved for the advanced agent.

---

## [2026-08-30] Decision: Introduce a structured flow evidence layer

**What we did:** Added an evidence adapter that converts aggregated `Flow`
objects into plain structured dictionaries suitable for downstream analysis
and LLM reasoning. The evidence preserves flow endpoints, protocol, timing,
packet and byte totals, directional statistics, and observed TCP flags.

**Why:** The packet parser and flow engine should remain independent of the
reasoning layer. A dedicated evidence representation provides a stable
interface between deterministic network analysis and the future AI agent,
without exposing internal domain objects directly to the LLM.

**Evidence:** Added tests covering preservation of flow statistics,
IPv4/IPv6 endpoints, directional TCP observations, and flow ordering.
The complete automated test suite passes with 20 tests. The real PCAP was
also converted from 60 aggregated flows into 60 structured evidence objects.

**Decision:** Use structured flow evidence as the interface between the
deterministic NetAgent network engine and downstream AI reasoning. Keep
observations separate from interpretations, hypotheses, and conclusions.

---

## [2026-08-30] Decision: Validate IPv6 parsing and flow aggregation against real PCAP traffic

**What we did:** Added IPv6 TCP and UDP parsing and flow-aggregation coverage, then
validated the implementation against `data/real/mac_small.pcap` using `tshark`.

**Why:** Unit tests verify expected behavior on controlled packets, but real PCAP
validation is needed to confirm that IPv6 addresses, transport protocols, ports,
packet sizes, directions, and flow aggregation are handled correctly on observed
traffic.

**Evidence:** The real PCAP contains IPv6 TCP, UDP, and ICMPv6 traffic. NetAgent
parsed the capture into 60 flows from 709 packets, including 14 ICMPv6, 95 UDP,
and 600 TCP packets which matches the real PCAP.

The complete automated test suite passes with 18 tests.

**Decision:** Consider IPv6 TCP and UDP parsing and flow aggregation validated for
the current project scope. Keep broader IPv6 edge cases such as extension-header
chains and fragmentation outside the current scope unless later evidence shows
they are needed.

---

## [2026-08-30] Decision: Treat TCP flags as independent observed evidence

**What we did:** Updated TCP flag accounting so combined flags such as
`SA`, `FA`, and `RA` contribute to each applicable flag counter.

**Why:** TCP packets can carry multiple flags simultaneously. Treating
flags as mutually exclusive would lose evidence from packets such as
FIN+ACK and RST+ACK.

**Evidence:** Added tests covering `FA` and `RA` and verified the complete
test suite passes.

---

## [2026-08-29] Decision: Preserve directional evidence within flows

**What we did:** Added `DirectionStats` as a separate model and made each
`Flow` track statistics independently for `A → B` and `B → A`.

**Why:** A flow represents a network conversation, but direction contains
important diagnostic information. For example, repeated SYN packets from
A to B with no SYN-ACK packets from B to A are materially different from a
successful TCP handshake or an explicit RST response. Aggregating packets
without preserving direction would lose this evidence.

`DirectionStats` is kept separate from `Flow` because directional packet,
byte, and TCP flag statistics form a coherent domain object that can be
updated independently for each side of a conversation.

**Evidence:** Flow tests cover successful TCP handshakes, SYNs without
responses, RST responses, bidirectional traffic, and one-way UDP traffic.
All 10 parser and flow tests pass.

---

## [2026-08-29] Decision: Establish a `src/` package layout

**What we did:** Adopted a `src/` layout with `pyproject.toml` and a setuptools
build backend. NetAgent is installed in editable mode with
`pip install -e ".[dev]"`.

**Why:** The first `pytest -q` run failed with
`ModuleNotFoundError: No module named 'src'`. The original test import
(`from src.netagent.parser import parse_pcap`) coupled the test to the
repository's source-directory structure. We changed the import to
`from netagent.parser import parse_pcap` and configured the project as an
installable package.

**Evidence:** After the packaging change:
`pytest -q` → `1 passed in 0.33s`.

**Decision:** Keep the `src/` layout and editable installation as the
development packaging strategy.

---

## [2026-08-29] Decision: Represent parsed packets as immutable data objects

**What we did:** Added a `Packet` dataclass using
`@dataclass(frozen=True)`.

**Why:** A parsed packet represents an observation from the PCAP. Once
parsed, that observation should not be mutated accidentally by downstream
analysis components.

**Evidence:** The `Packet` model is used by `parse_pcap()` and the parser
test successfully validates the resulting object.

**Decision:** Treat parsed packet observations as immutable inputs to
downstream flow aggregation and analysis.

---

## [2026-08-29] Decision: Start with Scapy for PCAP parsing

**What we did:** Added and pinned Scapy 2.7.0 as the initial packet parsing
dependency.

**Why:** We need to validate the structured network-evidence architecture
before investing in a custom high-performance parser. Scapy lets us
rapidly test the pipeline from PCAP data to structured packet objects.

**Evidence:** A synthetic TCP packet was written to a PCAP, parsed by
`parse_pcap()`, and validated successfully by the automated test.

**Decision:** Continue with Scapy during the initial evidence-engine
development. Reconsider the parser implementation later if performance,
coverage, or challenge constraints justify it.
