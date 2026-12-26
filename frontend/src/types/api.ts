export interface HealthResponse {
  status: 'ok'
}

export interface NetworkInterface {
  name: string
  is_up: boolean | null
  ipv4: string | null
  ipv4_addresses: IPv4InterfaceAddress[]
  ipv6: string[]
  mac_address: string | null
  subnet_mask: string | null
  broadcast: string | null
  mtu: number | null
  speed_mbps: number | null
  is_loopback: boolean | null
  interface_type: InterfaceClassification
}

export type InterfaceClassification =
  | 'physical'
  | 'virtual'
  | 'loopback'
  | 'unknown'

export interface IPv4InterfaceAddress {
  address: string
  subnet_mask: string | null
  broadcast: string | null
  is_link_local: boolean
  cidr: string | null
  network_address: string | null
  network_broadcast: string | null
  usable_host_count: number | null
}

export interface NetworkInterfacesResponse {
  interfaces: NetworkInterface[]
}

export interface NetworkTarget {
  interface_name: string
  interface_type: InterfaceClassification
  ipv4: string
  subnet_mask: string
  target_subnet: string
  network_address: string
  broadcast_address: string
  usable_host_count: number
  scan_allowed: boolean
  limitation: string | null
}

export interface NetworkTargetsResponse {
  targets: NetworkTarget[]
  host_limit: number
}

export interface ScanCapabilities {
  scapy_available: boolean
  npcap_installed: boolean | null
  elevated: boolean | null
  active_arp_available: boolean
  active_arp_message: string | null
  arp_cache_available: boolean
  arp_cache_message: string | null
  host_limit: number
}

export type DiscoveryMethod = 'active_arp' | 'arp_cache'
export type ScanStatus =
  | 'queued'
  | 'scanning'
  | 'cancelling'
  | 'completed'
  | 'failed'
  | 'cancelled'

export interface NetworkDevice {
  ipv4: string
  mac_address: string | null
  hostname: string | null
  discovery_method: DiscoveryMethod
  first_discovered_at: string | null
  last_seen_at: string | null
}

export interface NetworkScanRequest {
  interface_name: string
  ipv4: string
  target_subnet: string
  method: DiscoveryMethod
  confirmed: boolean
}

export interface NetworkScanResponse {
  scan_id: string
  interface_name: string
  ipv4: string
  target_subnet: string
  method: DiscoveryMethod
  status: ScanStatus
  progress: number
  progress_message: string
  started_at: string
  completed_at: string | null
  devices: NetworkDevice[]
  error: string | null
}
