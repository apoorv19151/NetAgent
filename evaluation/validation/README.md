# Real PCAP Validation

## Capture

PCAP: `data/real/mac_small.pcap`

Independent reference: `tshark`

## IPv4 packet validation

| Metric | tshark | NetAgent |
|---|---:|---:|
| IPv4 TCP packets | 10 | 10 |
| IPv4 UDP packets | 16 | 16 |

Result: **Match**

## IPv4 TCP flow validation

Flow:

`148.113.9.57:443 ↔ 172.20.10.2:59229`

| Metric | tshark | NetAgent |
|---|---:|---:|
| Packets | 10 | 10 |
| A → B packets | 5 | 5 |
| B → A packets | 5 | 5 |
| Total bytes | 624 | 624 |
| Duration | 11.359254s | 11.359254s |

Result: **Match**

## IPv6 TCP flow validation

Flow:

`2409:40c0:103f:1737:2074:3636:531d:9f64:59383 ↔ 2a01:b740:a14:f100::198:443`

| Metric | tshark | NetAgent |
|---|---:|---:|
| Packets | 33 | 33 |
| Total bytes | 12,270 | 12,270 |
| A → B packets | 17 | 17 |
| A → B bytes | 4,712 | 4,712 |
| B → A packets | 16 | 16 |
| B → A bytes | 7,558 | 7,558 |
| SYN | 1 | 1 |
| SYN-ACK | 1 | 1 |
| FIN | 2 | 2 |
| RST | 0 | 0 |

Result: **Match**

## IPv6 UDP flow validation

Flow:

`2404:6800:4009:809::200e:443 ↔ 2409:40c0:103f:1737:2074:3636:531d:9f64:58074`

| Metric | tshark | NetAgent |
|---|---:|---:|
| Packets | 25 | 25 |
| Total bytes | 12,026 | 12,026 |
| A → B packets | 14 | 14 |
| A → B bytes | 6,691 | 6,691 |
| B → A packets | 11 | 11 |
| B → A bytes | 5,335 | 5,335 |

Result: **Match**

## Overall interpretation

The validation confirms that NetAgent correctly parses and aggregates representative IPv4 and IPv6 traffic from the real PCAP.

For IPv6, representative TCP and UDP flows were independently checked against `tshark`. Packet counts, byte counts, endpoints, transport ports, directions, and TCP control-flag observations matched.

TCP control flags are interpreted only as **observed evidence**. The presence or absence of a particular flag in the capture does not by itself establish the outcome of a connection beyond what was actually observed.
