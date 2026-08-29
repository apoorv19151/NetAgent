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
    