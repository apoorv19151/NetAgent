# Improvement Changelog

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
