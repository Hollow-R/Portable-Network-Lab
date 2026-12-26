from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


InterfaceClassification = Literal["physical", "virtual", "loopback", "unknown"]
DiscoveryMethod = Literal["active_arp", "arp_cache"]
ScanStatus = Literal[
    "queued", "scanning", "cancelling", "completed", "failed", "cancelled"
]


class IPv4InterfaceAddress(BaseModel):
    address: str
    subnet_mask: str | None
    broadcast: str | None
    is_link_local: bool
    cidr: str | None
    network_address: str | None
    network_broadcast: str | None
    usable_host_count: int | None


class NetworkInterface(BaseModel):
    name: str
    is_up: bool | None
    ipv4: str | None
    ipv4_addresses: list[IPv4InterfaceAddress] = Field(default_factory=list)
    ipv6: list[str] = Field(default_factory=list)
    mac_address: str | None
    subnet_mask: str | None
    broadcast: str | None
    mtu: int | None
    speed_mbps: int | None
    is_loopback: bool | None
    interface_type: InterfaceClassification


class NetworkInterfacesResponse(BaseModel):
    interfaces: list[NetworkInterface]


class NetworkTarget(BaseModel):
    interface_name: str
    interface_type: InterfaceClassification
    ipv4: str
    subnet_mask: str
    target_subnet: str
    network_address: str
    broadcast_address: str
    usable_host_count: int
    scan_allowed: bool
    limitation: str | None


class NetworkTargetsResponse(BaseModel):
    targets: list[NetworkTarget]
    host_limit: int


class ScanCapabilitiesResponse(BaseModel):
    scapy_available: bool
    npcap_installed: bool | None
    elevated: bool | None
    active_arp_available: bool
    active_arp_message: str | None
    arp_cache_available: bool
    arp_cache_message: str | None
    host_limit: int


class NetworkScanRequest(BaseModel):
    interface_name: str = Field(min_length=1)
    ipv4: str
    target_subnet: str
    method: DiscoveryMethod
    confirmed: bool = False


class NetworkDevice(BaseModel):
    ipv4: str
    mac_address: str | None
    hostname: str | None
    discovery_method: DiscoveryMethod
    first_discovered_at: datetime | None
    last_seen_at: datetime | None


class NetworkScanResponse(BaseModel):
    scan_id: str
    interface_name: str
    ipv4: str
    target_subnet: str
    method: DiscoveryMethod
    status: ScanStatus
    progress: int
    progress_message: str
    started_at: datetime
    completed_at: datetime | None
    devices: list[NetworkDevice]
    error: str | None
