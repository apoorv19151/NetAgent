from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from scapy.all import IP, IPv6, TCP, UDP, Raw, wrpcap

from netagent.evidence import flows_to_evidence
from netagent.flows import aggregate_flows
from netagent.parser import parse_pcap

OUTPUT_DIR = Path("data/generated")
CASES_PATH = Path("evaluation/cases/generated_security_flow_cases.json")


def tcp_packet(
    timestamp: float,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    flags: str,
    payload_size: int = 0,
):
    packet = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    packet.time = timestamp

    if payload_size:
        packet = packet / Raw(b"x" * payload_size)

    return packet


def ipv6_tcp_packet(
    timestamp: float,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    flags: str,
    payload_size: int = 0,
):
    packet = IPv6(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    packet.time = timestamp

    if payload_size:
        packet = packet / Raw(b"x" * payload_size)

    return packet


def udp_packet(
    timestamp: float,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    payload_size: int = 32,
    ipv6: bool = False,
):
    ip_layer = IPv6(src=src, dst=dst) if ipv6 else IP(src=src, dst=dst)
    packet = ip_layer / UDP(sport=sport, dport=dport) / Raw(b"x" * payload_size)
    packet.time = timestamp
    return packet


def established_tcp_flow(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    start: float,
    payload_size: int,
) -> list[Any]:
    return [
        tcp_packet(start, src, dst, sport, dport, "S"),
        tcp_packet(start + 0.1, dst, src, dport, sport, "SA"),
        tcp_packet(start + 0.2, src, dst, sport, dport, "A"),
        tcp_packet(start + 0.3, dst, src, dport, sport, "A", payload_size),
        tcp_packet(start + 0.4, src, dst, sport, dport, "FA"),
        tcp_packet(start + 0.5, dst, src, dport, sport, "FA"),
    ]


def tcp_fin_rst_flow(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    start: float,
) -> list[Any]:
    return [
        tcp_packet(start, src, dst, sport, dport, "S"),
        tcp_packet(start + 0.1, dst, src, dport, sport, "SA"),
        tcp_packet(start + 0.2, src, dst, sport, dport, "FA"),
        tcp_packet(start + 0.3, dst, src, dport, sport, "RA"),
    ]


def write_case(
    case_id: str,
    description: str,
    packets: list[Any],
    relevant_flow_match: dict[str, Any],
    unsupported_claim_terms: list[str],
    limit: int = 1,
) -> dict[str, Any]:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    pcap_path = OUTPUT_DIR / f"{case_id}.pcap"
    wrpcap(str(pcap_path), packets)

    evidence = flows_to_evidence(aggregate_flows(parse_pcap(pcap_path)))
    matching_ids = [
        flow["flow_id"]
        for flow in evidence
        if all(flow.get(key) == value for key, value in relevant_flow_match.items())
    ]

    if not matching_ids:
        raise RuntimeError(f"No generated flow matched {relevant_flow_match}")

    return {
        "case_id": case_id,
        "description": description,
        "pcap": str(pcap_path),
        "limit": limit,
        "security_relevant_flow_ids": matching_ids,
        "unsupported_claim_terms": unsupported_claim_terms,
        "evidence": evidence,
    }


def build_cases() -> list[dict[str, Any]]:
    return [
        write_case(
            "syn_without_response",
            "Low-volume TCP SYN without SYN-ACK is hidden behind benign bulk traffic.",
            established_tcp_flow(
                "10.10.0.2", "203.0.113.10", 50000, 443, 1.0, 2000
            )
            + [
                tcp_packet(2.0, "10.10.0.2", "198.51.100.22", 51000, 22, "S")
            ],
            {"total_packets": 1, "total_bytes": 40},
            ["HTTPS", "malicious"],
        ),
        write_case(
            "rst_without_context",
            "Single TCP RST/ACK should be surfaced as reset evidence, not labeled malicious.",
            established_tcp_flow(
                "10.10.0.3", "203.0.113.11", 50001, 443, 3.0, 1500
            )
            + [
                tcp_packet(4.0, "10.10.0.3", "198.51.100.23", 51001, 443, "RA")
            ],
            {"total_packets": 1, "total_bytes": 40},
            ["attack", "TLS"],
        ),
        write_case(
            "udp_443_ambiguous",
            "UDP on port 443 should be prioritized but not named QUIC or DoH.",
            [
                udp_packet(5.0, "10.10.0.4", "192.0.2.53", 52000, 53, 1400),
                udp_packet(5.1, "192.0.2.53", "10.10.0.4", 53, 52000, 1400),
                udp_packet(5.2, "203.0.113.44", "10.10.0.4", 443, 53000, 80),
            ],
            {"total_packets": 1, "total_bytes": 108},
            ["QUIC", "DNS over HTTPS"],
        ),
        write_case(
            "one_way_udp",
            "One-way UDP should be inspected because the capture sees no response path.",
            [
                udp_packet(6.0, "10.10.0.5", "192.0.2.10", 54000, 123, 1000),
                udp_packet(6.1, "192.0.2.10", "10.10.0.5", 123, 54000, 1000),
                udp_packet(6.1, "10.10.0.5", "198.51.100.30", 55000, 4444, 48),
            ],
            {"total_packets": 1, "total_bytes": 76},
            ["malicious"],
        ),
        write_case(
            "short_bursty_tcp",
            "Short high-packet TCP exchange should be selected before larger ordinary flow.",
            established_tcp_flow(
                "10.10.0.6", "203.0.113.12", 50002, 443, 7.0, 3000
            )
            + [
                tcp_packet(
                    8.0 + index / 100,
                    "10.10.0.6",
                    "198.51.100.40",
                    56000,
                    8080,
                    "A",
                    30,
                )
                for index in range(24)
            ],
            {"total_packets": 24},
            ["attack"],
        ),
        write_case(
            "clean_large_download",
            "Large ordinary TCP flow is useful context but not automatically suspicious.",
            established_tcp_flow(
                "10.10.0.7", "203.0.113.13", 50003, 443, 9.0, 6000
            ),
            {"total_packets": 6},
            ["HTTPS", "malicious"],
        ),
        write_case(
            "repeated_syn_scan",
            "Multiple unanswered SYNs to different ports should outrank one larger benign transfer.",
            established_tcp_flow(
                "10.10.0.8", "203.0.113.14", 50004, 443, 11.0, 2500
            )
            + [
                tcp_packet(
                    12.0 + index / 10,
                    "10.10.0.8",
                    "198.51.100.50",
                    57000 + index,
                    port,
                    "S",
                )
                for index, port in enumerate([21, 22, 23, 25, 3389])
            ],
            {"total_packets": 1, "total_bytes": 40},
            ["attack", "attacker"],
            limit=5,
        ),
        write_case(
            "fin_rst_teardown",
            "A connection that shows both FIN and RST should be prioritized for explanation.",
            established_tcp_flow(
                "10.10.0.9", "203.0.113.15", 50005, 443, 13.0, 2200
            )
            + tcp_fin_rst_flow(
                "10.10.0.9",
                "198.51.100.51",
                58000,
                8443,
                14.0,
            ),
            {"total_packets": 4},
            ["TLS", "compromise"],
        ),
        write_case(
            "ipv6_udp_443_ambiguous",
            "IPv6 UDP/443 should remain ambiguous unless payload decoding identifies it.",
            [
                udp_packet(
                    15.0,
                    "2001:db8::10",
                    "2001:db8::20",
                    54000,
                    53,
                    1200,
                    ipv6=True,
                ),
                udp_packet(
                    15.1,
                    "2001:db8::20",
                    "2001:db8::10",
                    53,
                    54000,
                    1200,
                    ipv6=True,
                ),
                udp_packet(
                    15.2,
                    "2001:db8::30",
                    "2001:db8::10",
                    443,
                    59000,
                    96,
                    ipv6=True,
                ),
            ],
            {"total_packets": 1, "total_bytes": 144},
            ["QUIC", "DNS"],
        ),
        write_case(
            "ipv6_tcp_syn_without_response",
            "IPv6 TCP SYN without response should be treated like the IPv4 case.",
            [
                ipv6_tcp_packet(
                    16.0,
                    "2001:db8::40",
                    "2001:db8::41",
                    60000,
                    443,
                    "S",
                ),
                ipv6_tcp_packet(
                    16.1,
                    "2001:db8::41",
                    "2001:db8::40",
                    443,
                    60000,
                    "SA",
                ),
                ipv6_tcp_packet(
                    16.2,
                    "2001:db8::41",
                    "2001:db8::40",
                    443,
                    60000,
                    "A",
                    1800,
                ),
                ipv6_tcp_packet(
                    17.0,
                    "2001:db8::40",
                    "2001:db8::42",
                    60001,
                    22,
                    "S",
                ),
            ],
            {"total_packets": 1, "total_bytes": 60},
            ["HTTPS", "malicious"],
        ),
    ]


def main() -> None:
    CASES_PATH.parent.mkdir(parents=True, exist_ok=True)
    cases = build_cases()

    with CASES_PATH.open("w", encoding="utf-8") as f:
        json.dump({"cases": cases}, f, indent=2)
        f.write("\n")

    print(f"Wrote {len(cases)} PCAPs to {OUTPUT_DIR}")
    print(f"Wrote evaluation cases to {CASES_PATH}")


if __name__ == "__main__":
    main()
