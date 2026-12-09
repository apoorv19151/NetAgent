# NetAgent

Does ranking network flows by behavior help an LLM produce a better-supported analysis than ranking flows by bytes? NetAgent reads a packet capture, aggregates packets into 
bidirectional flows, and compares two ways of choosing evidence for the same LLM. It also includes a local flow inspector for network engineers who want to review an entire 
capture.

## How it works

`PCAP → packet parsing → bidirectional flows → top 10 flows → LLM analysis`

- **Baseline** ranks flows by total bytes.
- **Advanced** ranks flows using a heuristic based on TCP flags, traffic direction, duration, packet count, and port number.
- **Both** parses the capture once and runs both rankings on the same evidence. Each ranking gets the same flow budget, prompt, and model. The output includes the selected flow IDs and each raw LLM analysis.

## Setup

From the repository root, with Python 3.12 or later:

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e '.[dev]'
python3 -m pytest
```

## Inspect a capture locally

```sh
python3 tools/inspect_pcap.py /path/to/capture.pcap 
```

The inspector shows packet counts by IP protocol and lists every parsed flow with its endpoints, duration, directional packet and byte counts, and TCP flag totals. It runs locally without an API key.

## Run the LLM comparison

Set `GROQ_API_KEY` in your shell. The default model is `openai/gpt-oss-120b`. Set `GROQ_MODEL` to choose another model for both modes. The comparison sends selected flow statistics, including endpoints, to Groq.

```sh
pcap=/path/to/capture.pcap
out="$(mktemp -d)"

python3 -m agent.compare "$pcap" --mode both > "$out/both.json"
python3 -m agent.compare "$pcap" --mode baseline > "$out/baseline.json"
python3 -m agent.compare "$pcap" --mode advanced > "$out/advanced.json"

ls -lh "$out"
```

`both` is the default and makes two API calls. Each single-mode command makes one. For a paired comparison, use the two analyses in `both.json`. The single-mode files are separate model runs.

## Cross-check flow statistics with TShark

`inspect_pcap.py` helps network engineers analyze packet captures by summarizing their flows. Verify the reported packet counts, byte counts, and durations with TShark.

```sh
python3 tools/inspect_pcap.py data/generated/one_way_udp.pcap
tshark -n -r data/generated/one_way_udp.pcap -q -z conv,udp
```

Both tools report the same endpoints, directional counts, and durations:

- **Bidirectional flow.** One 1,028-byte packet each way, for 2,056 bytes total over 0.100 seconds.
- **One-way flow.** One 76-byte packet toward port 4444, with zero packets in the reverse direction.

## Interpreting the comparison

The baseline prioritizes high-volume flows. The advanced ranking can surface smaller flows with patterns worth inspecting, such as one-way traffic or TCP resets. On small captures, both rankings may send the same flows in a different order. When a capture exceeds the flow budget, they may also select different flows.

The ranking determines what the LLM sees. Whether that leads to a better analysis depends on which observations the model surfaces and how well the evidence supports its claims.

## Results

On one real capture, NetAgent parsed 259,552 packets into 224 bidirectional flows. Each ranking sent 10 flows to the same LLM, with only two flows in common. The byte-based baseline highlighted a 262.5 MB TCP transfer. The advanced ranking surfaced low-volume activity, including one-way UDP packets and a single-packet TCP reset.

The different selections changed what the model reported. They also exposed a factual error: the advanced analysis said roughly 96% of flow-210’s packets went in one direction. The parsed evidence showed 82% of packets and 97% of bytes in that direction. This run shows that ranking changes which evidence reaches the LLM. Whether that improves analysis quality remains open.
