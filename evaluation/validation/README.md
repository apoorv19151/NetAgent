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

## TCP flow validation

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

## Interpretation

This validation confirms that NetAgent correctly reconstructs this
observed IPv4 TCP conversation from the PCAP.

The capture contains additional traffic that is not currently represented
by the IPv4-focused parser. In particular, IPv6 support remains a planned
parser improvement.

TCP control flags are interpreted only as **observed evidence**. For this
flow, the absence of SYN/SYN-ACK packets means that those packets were not
observed in this capture; it does not establish that the TCP handshake
failed.
