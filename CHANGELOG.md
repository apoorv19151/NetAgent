# Improvement Changelog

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
