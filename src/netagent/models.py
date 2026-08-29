from dataclasses import dataclass
from typing import Optional

@dataclass(frozen=True)
class Packet:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    length: int
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[str] = None

@dataclass
class DirectionStats:
    packet_count: int = 0
    byte_count: int = 0
    syn_count: int = 0
    syn_ack_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0

@dataclass
class Flow:
    flow_id: str
    endpoint_a_ip: str
    endpoint_a_port: Optional[int]
    endpoint_b_ip: str
    endpoint_b_port: Optional[int]
    protocol: str
    start_time: float
    end_time: float
    a_to_b: DirectionStats
    b_to_a: DirectionStats

    @property
    def duration(self) -> float:
        return self.end_time - self.start_time

    @property
    def total_packets(self) -> int:
        return self.a_to_b.packet_count + self.b_to_a.packet_count

    @property
    def total_bytes(self) -> int:
        return self.a_to_b.byte_count + self.b_to_a.byte_count
    