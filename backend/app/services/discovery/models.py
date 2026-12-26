from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class ArpObservation:
    ipv4: str
    mac_address: str
    discovery_method: Literal["active_arp", "arp_cache"]
