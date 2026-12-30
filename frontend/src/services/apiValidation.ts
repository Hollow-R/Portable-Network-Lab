import type {
  HealthResponse,
  InterfaceClassification,
  IPv4InterfaceAddress,
  NetworkDevice,
  NetworkInterface,
  NetworkInterfacesResponse,
  NetworkScanResponse,
  NetworkTarget,
  NetworkTargetsResponse,
  ScanCapabilities,
} from '../types/api'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isString(value: unknown): value is string {
  return typeof value === 'string'
}

function isNullableString(value: unknown): value is string | null {
  return value === null || isString(value)
}

function isBooleanOrNull(value: unknown): value is boolean | null {
  return value === null || typeof value === 'boolean'
}

function isNumberOrNull(value: unknown): value is number | null {
  return value === null || (typeof value === 'number' && Number.isFinite(value))
}

function isNonNegativeInteger(value: unknown): value is number {
  return (
    typeof value === 'number' && Number.isInteger(value) && value >= 0
  )
}

function isTimestamp(value: unknown): value is string {
  return isString(value) && !Number.isNaN(Date.parse(value))
}

function isTimestampOrNull(value: unknown): value is string | null {
  return (
    value === null ||
    isTimestamp(value)
  )
}

function isClassification(value: unknown): value is InterfaceClassification {
  return (
    value === 'physical' ||
    value === 'virtual' ||
    value === 'loopback' ||
    value === 'unknown'
  )
}

function isIpv4InterfaceAddress(
  value: unknown,
): value is IPv4InterfaceAddress {
  return (
    isRecord(value) &&
    isString(value.address) &&
    isNullableString(value.subnet_mask) &&
    isNullableString(value.broadcast) &&
    typeof value.is_link_local === 'boolean' &&
    isNullableString(value.cidr) &&
    isNullableString(value.network_address) &&
    isNullableString(value.network_broadcast) &&
    (value.usable_host_count === null ||
      isNonNegativeInteger(value.usable_host_count))
  )
}

function isNetworkInterface(value: unknown): value is NetworkInterface {
  return (
    isRecord(value) &&
    isString(value.name) &&
    isBooleanOrNull(value.is_up) &&
    isNullableString(value.ipv4) &&
    Array.isArray(value.ipv4_addresses) &&
    value.ipv4_addresses.every(isIpv4InterfaceAddress) &&
    Array.isArray(value.ipv6) &&
    value.ipv6.every(isString) &&
    isNullableString(value.mac_address) &&
    isNullableString(value.subnet_mask) &&
    isNullableString(value.broadcast) &&
    isNumberOrNull(value.mtu) &&
    isNumberOrNull(value.speed_mbps) &&
    isBooleanOrNull(value.is_loopback) &&
    isClassification(value.interface_type)
  )
}

function isNetworkTarget(value: unknown): value is NetworkTarget {
  return (
    isRecord(value) &&
    isString(value.interface_name) &&
    isClassification(value.interface_type) &&
    isString(value.ipv4) &&
    isString(value.subnet_mask) &&
    isString(value.target_subnet) &&
    isString(value.network_address) &&
    isString(value.broadcast_address) &&
    isNonNegativeInteger(value.usable_host_count) &&
    typeof value.scan_allowed === 'boolean' &&
    isNullableString(value.limitation)
  )
}

function isNetworkDevice(value: unknown): value is NetworkDevice {
  return (
    isRecord(value) &&
    isString(value.ipv4) &&
    isNullableString(value.mac_address) &&
    isNullableString(value.hostname) &&
    (value.discovery_method === 'active_arp' ||
      value.discovery_method === 'arp_cache') &&
    isTimestampOrNull(value.first_discovered_at) &&
    isTimestampOrNull(value.last_seen_at)
  )
}

export function isHealthResponse(value: unknown): value is HealthResponse {
  return isRecord(value) && value.status === 'ok'
}

export function isNetworkInterfacesResponse(
  value: unknown,
): value is NetworkInterfacesResponse {
  return (
    isRecord(value) &&
    Array.isArray(value.interfaces) &&
    value.interfaces.every(isNetworkInterface)
  )
}

export function isNetworkTargetsResponse(
  value: unknown,
): value is NetworkTargetsResponse {
  return (
    isRecord(value) &&
    Array.isArray(value.targets) &&
    value.targets.every(isNetworkTarget) &&
    isNonNegativeInteger(value.host_limit)
  )
}

export function isScanCapabilities(value: unknown): value is ScanCapabilities {
  return (
    isRecord(value) &&
    typeof value.scapy_available === 'boolean' &&
    isBooleanOrNull(value.npcap_installed) &&
    isBooleanOrNull(value.elevated) &&
    typeof value.active_arp_available === 'boolean' &&
    isNullableString(value.active_arp_message) &&
    typeof value.arp_cache_available === 'boolean' &&
    isNullableString(value.arp_cache_message) &&
    isNonNegativeInteger(value.host_limit)
  )
}

export function isNetworkScanResponse(
  value: unknown,
): value is NetworkScanResponse {
  return (
    isRecord(value) &&
    isString(value.scan_id) &&
    isString(value.interface_name) &&
    isString(value.ipv4) &&
    isString(value.target_subnet) &&
    (value.method === 'active_arp' || value.method === 'arp_cache') &&
    (value.status === 'queued' ||
      value.status === 'scanning' ||
      value.status === 'cancelling' ||
      value.status === 'completed' ||
      value.status === 'failed' ||
      value.status === 'cancelled') &&
    isNonNegativeInteger(value.progress) &&
    value.progress <= 100 &&
    isString(value.progress_message) &&
    isTimestamp(value.started_at) &&
    isTimestampOrNull(value.completed_at) &&
    Array.isArray(value.devices) &&
    value.devices.every(isNetworkDevice) &&
    isNullableString(value.error)
  )
}
