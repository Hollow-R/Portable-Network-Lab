import { useEffect, useState } from 'react'
import {
  CircleAlert,
  CircleHelp,
  Network,
  RefreshCw,
  Router,
  ShieldCheck,
  Square,
} from 'lucide-react'

import {
  cancelNetworkScan,
  getNetworkInterfaces,
  getNetworkScan,
  getNetworkTargets,
  getScanCapabilities,
  startNetworkScan,
} from '../services/api'
import type {
  DiscoveryMethod,
  InterfaceClassification,
  NetworkInterface,
  NetworkScanResponse,
  NetworkTarget,
  ScanCapabilities,
} from '../types/api'

type LoadState<T> =
  | { status: 'loading' }
  | { status: 'loaded'; value: T }
  | { status: 'error'; message: string }

function classificationLabel(value: InterfaceClassification): string {
  return value.charAt(0).toUpperCase() + value.slice(1)
}

function interfaceIsLoopback(networkInterface: NetworkInterface): boolean {
  return (
    networkInterface.interface_type === 'loopback' ||
    networkInterface.is_loopback === true
  )
}

function targetKey(target: NetworkTarget): string {
  return `${target.interface_name}|${target.ipv4}|${target.target_subnet}`
}

function formatTimestamp(timestamp: string | null): string {
  if (timestamp === null) {
    return 'Unavailable'
  }
  return new Date(timestamp).toLocaleString()
}

function StatusDot({ active }: { active: boolean }) {
  return (
    <span
      className={`h-1.5 w-1.5 rounded-full ${
        active ? 'bg-accent' : 'bg-slate-500'
      }`}
    />
  )
}

export function NetworkDiscovery() {
  const [interfacesState, setInterfacesState] = useState<
    LoadState<NetworkInterface[]>
  >({ status: 'loading' })
  const [targetsState, setTargetsState] = useState<
    LoadState<{ targets: NetworkTarget[]; hostLimit: number }>
  >({ status: 'loading' })
  const [capabilitiesState, setCapabilitiesState] =
    useState<LoadState<ScanCapabilities>>({ status: 'loading' })
  const [selectedTargetKey, setSelectedTargetKey] = useState('')
  const [method, setMethod] = useState<DiscoveryMethod>('active_arp')
  const [confirmed, setConfirmed] = useState(false)
  const [scanJob, setScanJob] = useState<NetworkScanResponse | null>(null)
  const [scanError, setScanError] = useState<string | null>(null)
  const [startingScan, setStartingScan] = useState(false)

  async function refreshInterfaces() {
    setInterfacesState({ status: 'loading' })
    try {
      const response = await getNetworkInterfaces()
      setInterfacesState({ status: 'loaded', value: response.interfaces })
    } catch (error) {
      setInterfacesState({
        status: 'error',
        message:
          error instanceof Error ? error.message : 'An unexpected error occurred.',
      })
    }
  }

  async function refreshTargets() {
    setTargetsState({ status: 'loading' })
    try {
      const response = await getNetworkTargets()
      setTargetsState({
        status: 'loaded',
        value: { targets: response.targets, hostLimit: response.host_limit },
      })
    } catch (error) {
      setTargetsState({
        status: 'error',
        message:
          error instanceof Error ? error.message : 'An unexpected error occurred.',
      })
    }
  }

  async function refreshCapabilities() {
    setCapabilitiesState({ status: 'loading' })
    try {
      setCapabilitiesState({
        status: 'loaded',
        value: await getScanCapabilities(),
      })
    } catch (error) {
      setCapabilitiesState({
        status: 'error',
        message:
          error instanceof Error ? error.message : 'An unexpected error occurred.',
      })
    }
  }

  useEffect(() => {
    void refreshInterfaces()
    void refreshTargets()
    void refreshCapabilities()
  }, [])

  const activeScanId =
    scanJob !== null &&
    ['queued', 'scanning', 'cancelling'].includes(scanJob.status)
      ? scanJob.scan_id
      : null

  useEffect(() => {
    if (activeScanId === null) {
      return
    }

    let isMounted = true
    const timer = window.setInterval(() => {
      void getNetworkScan(activeScanId)
        .then((result) => {
          if (isMounted) {
            setScanJob(result)
          }
        })
        .catch((error: unknown) => {
          if (isMounted) {
            const message =
              error instanceof Error
                ? error.message
                : 'Unable to retrieve scan progress.'
            setScanError(message)
            setScanJob((current) =>
              current === null
                ? current
                : { ...current, status: 'failed', error: message },
            )
          }
        })
    }, 750)

    return () => {
      isMounted = false
      window.clearInterval(timer)
    }
  }, [activeScanId])

  const interfaces =
    interfacesState.status === 'loaded' ? interfacesState.value : []
  const targets =
    targetsState.status === 'loaded' ? targetsState.value.targets : []
  const capabilities =
    capabilitiesState.status === 'loaded' ? capabilitiesState.value : null
  const selectedTarget = targets.find(
    (target) => targetKey(target) === selectedTargetKey,
  )

  const activeConnections = interfaces.filter(
    (item) => item.is_up === true && !interfaceIsLoopback(item),
  ).length
  const activePhysical = interfaces.filter(
    (item) => item.is_up === true && item.interface_type === 'physical',
  ).length
  const activeVirtual = interfaces.filter(
    (item) => item.is_up === true && item.interface_type === 'virtual',
  ).length
  const inactive = interfaces.filter(
    (item) => item.is_up === false && !interfaceIsLoopback(item),
  ).length
  const loopbacks = interfaces.filter(interfaceIsLoopback).length
  const withoutValidIpv4 = interfaces.filter(
    (item) =>
      !item.ipv4_addresses.some(
        (address) => address.cidr !== null && !address.is_link_local,
      ),
  ).length
  const unknownActive = interfaces.filter(
    (item) =>
      item.is_up === true &&
      item.interface_type === 'unknown' &&
      !interfaceIsLoopback(item),
  ).length
  const linkLocalCount = interfaces.reduce(
    (count, item) =>
      count + item.ipv4_addresses.filter((address) => address.is_link_local).length,
    0,
  )

  async function beginScan() {
    if (
      selectedTarget === undefined ||
      !selectedTarget.scan_allowed ||
      !confirmed
    ) {
      return
    }

    setStartingScan(true)
    setScanError(null)
    setScanJob(null)

    try {
      const result = await startNetworkScan({
        interface_name: selectedTarget.interface_name,
        ipv4: selectedTarget.ipv4,
        target_subnet: selectedTarget.target_subnet,
        method,
        confirmed: true,
      })
      setScanJob(result)
    } catch (error) {
      setScanError(
        error instanceof Error ? error.message : 'Unable to start the scan.',
      )
    } finally {
      setStartingScan(false)
    }
  }

  async function cancelScan() {
    if (scanJob === null) {
      return
    }

    try {
      setScanJob(await cancelNetworkScan(scanJob.scan_id))
    } catch (error) {
      setScanError(
        error instanceof Error ? error.message : 'Unable to cancel the scan.',
      )
    }
  }

  const stats = [
    { label: 'Total interfaces', value: interfaces.length },
    { label: 'Active connections', value: activeConnections },
    { label: 'Active physical', value: activePhysical },
    { label: 'Active virtual', value: activeVirtual },
    { label: 'Inactive', value: inactive },
    { label: 'Loopback', value: loopbacks },
    { label: 'No valid IPv4', value: withoutValidIpv4 },
  ]

  return (
    <div className="space-y-8">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="mb-2 text-xs font-semibold uppercase tracking-[0.18em] text-accent">
            Network
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Network Discovery
          </h1>
          <p className="mt-2 text-sm text-muted">
            Inspect this computer&apos;s interfaces and discover devices on an
            explicitly selected local subnet.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            void refreshInterfaces()
            void refreshTargets()
            void refreshCapabilities()
          }}
          disabled={
            interfacesState.status === 'loading' ||
            targetsState.status === 'loading'
          }
          className="inline-flex items-center gap-2 rounded-md border border-line bg-panel px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-slate-500 hover:text-white disabled:cursor-wait disabled:opacity-50"
        >
          <RefreshCw
            size={14}
            className={
              interfacesState.status === 'loading' ||
              targetsState.status === 'loading'
                ? 'animate-spin'
                : ''
            }
          />
          Refresh interfaces
        </button>
      </header>

      <section aria-labelledby="interface-overview">
        <div className="mb-3 flex items-center gap-2">
          <Network size={16} className="text-accent" />
          <h2
            id="interface-overview"
            className="text-sm font-medium text-slate-200"
          >
            Interface overview
          </h2>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-4">
          {stats.map(({ label, value }) => (
            <div
              key={label}
              className="rounded-lg border border-line bg-panel p-4"
            >
              <p className="text-xs text-muted">{label}</p>
              <p className="mt-2 text-2xl font-semibold tabular-nums text-white">
                {interfacesState.status === 'loaded' ? value : '—'}
              </p>
            </div>
          ))}
        </div>
        {interfacesState.status === 'loaded' && unknownActive > 0 && (
          <p className="mt-3 text-xs text-muted">
            {unknownActive} active {unknownActive === 1 ? 'interface has' : 'interfaces have'}{' '}
            an unknown classification. They are counted in Active connections,
            but not as physical or virtual.
          </p>
        )}
      </section>

      <section aria-labelledby="network-interfaces">
        <div className="mb-3 flex items-center gap-2">
          <Network size={16} className="text-accent" />
          <h2
            id="network-interfaces"
            className="text-sm font-medium text-slate-200"
          >
            Network interfaces
          </h2>
        </div>

        {linkLocalCount > 0 && (
          <div className="mb-3 flex items-start gap-3 rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-4">
            <CircleAlert size={17} className="mt-0.5 shrink-0 text-amber-200" />
            <p className="text-xs leading-5 text-amber-100/80">
              {linkLocalCount} link-local IPv4{' '}
              {linkLocalCount === 1 ? 'address was' : 'addresses were'} reported
              in the 169.254.0.0/16 range. This can mean the interface did not
              obtain a normal DHCP IPv4 configuration; it is informational and
              does not by itself indicate a network failure.
            </p>
          </div>
        )}

        {interfacesState.status === 'loading' && (
          <div
            aria-live="polite"
            className="rounded-lg border border-line bg-panel p-5 text-sm text-muted"
          >
            Reading network interface information…
          </div>
        )}

        {interfacesState.status === 'error' && (
          <div
            role="alert"
            className="rounded-lg border border-rose-400/20 bg-rose-400/[0.04] p-5 text-sm text-rose-200"
          >
            Unable to load interfaces: {interfacesState.message}
          </div>
        )}

        {interfacesState.status === 'loaded' && interfaces.length === 0 && (
          <div className="rounded-lg border border-line bg-panel p-5 text-sm text-muted">
            The operating system did not report any network interfaces.
          </div>
        )}

        {interfacesState.status === 'loaded' && interfaces.length > 0 && (
          <div className="overflow-hidden rounded-lg border border-line bg-panel">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-line text-[10px] uppercase tracking-[0.12em] text-muted">
                    <th scope="col" className="px-4 py-3 font-medium">
                      Interface
                    </th>
                    <th scope="col" className="px-4 py-3 font-medium">
                      Status
                    </th>
                    <th scope="col" className="px-4 py-3 font-medium">
                      IPv4 address
                    </th>
                    <th scope="col" className="px-4 py-3 font-medium">
                      MAC address
                    </th>
                    <th scope="col" className="px-4 py-3 font-medium">
                      Speed
                    </th>
                    <th scope="col" className="px-4 py-3 font-medium">
                      MTU
                    </th>
                    <th scope="col" className="px-4 py-3 font-medium">
                      Details
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {interfaces.map((networkInterface) => (
                    <tr
                      key={networkInterface.name}
                      className="align-top text-slate-300"
                    >
                      <td className="px-4 py-4">
                        <p className="font-medium text-slate-100">
                          {networkInterface.name}
                        </p>
                        <p className="mt-1 text-[10px] text-muted">
                          {classificationLabel(networkInterface.interface_type)}
                        </p>
                      </td>
                      <td className="px-4 py-4">
                        <span
                          className={`inline-flex items-center gap-2 ${
                            networkInterface.is_up === true
                              ? 'text-accent'
                              : networkInterface.is_up === false
                                ? 'text-slate-400'
                                : 'text-amber-200'
                          }`}
                        >
                          <StatusDot active={networkInterface.is_up === true} />
                          {networkInterface.is_up === true
                            ? 'Active'
                            : networkInterface.is_up === false
                              ? 'Inactive'
                              : 'Unknown'}
                        </span>
                      </td>
                      <td className="px-4 py-4 font-mono">
                        {networkInterface.ipv4_addresses.length > 0 ? (
                          <div className="space-y-1.5">
                            {networkInterface.ipv4_addresses.map((address) => (
                              <div
                                key={address.address}
                                className="flex flex-wrap items-center gap-1.5"
                              >
                                <span>{address.address}</span>
                                {address.is_link_local && (
                                  <span className="rounded border border-amber-300/20 bg-amber-300/[0.06] px-1.5 py-0.5 font-sans text-[9px] text-amber-200">
                                    Link-local
                                  </span>
                                )}
                              </div>
                            ))}
                          </div>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="px-4 py-4 font-mono">
                        {networkInterface.mac_address ?? '—'}
                      </td>
                      <td className="px-4 py-4">
                        {networkInterface.speed_mbps === null
                          ? '—'
                          : `${networkInterface.speed_mbps} Mbps`}
                      </td>
                      <td className="px-4 py-4">
                        {networkInterface.mtu ?? '—'}
                      </td>
                      <td className="px-4 py-4">
                        <details>
                          <summary className="cursor-pointer text-accent marker:text-muted hover:text-white">
                            View
                          </summary>
                          <div className="mt-3 min-w-64 space-y-2 text-[11px] leading-5 text-muted">
                            <p>
                              <span className="text-slate-300">Classification:</span>{' '}
                              {classificationLabel(networkInterface.interface_type)}
                            </p>
                            <p>
                              <span className="text-slate-300">IPv4:</span>{' '}
                              {networkInterface.ipv4_addresses.length > 0
                                ? networkInterface.ipv4_addresses
                                    .map((address) => address.address)
                                    .join(', ')
                                : 'Unavailable'}
                            </p>
                            {networkInterface.ipv4_addresses.map((address) => (
                              <div
                                key={address.address}
                                className="rounded border border-line/70 p-2"
                              >
                                <p className="font-mono text-slate-300">
                                  {address.address}
                                  {address.is_link_local && ' · Link-local'}
                                </p>
                                <p>
                                  Subnet mask: {address.subnet_mask ?? 'Unavailable'}
                                </p>
                                <p>
                                  Broadcast: {address.broadcast ?? 'Unavailable'}
                                </p>
                                <p>
                                  Network: {address.network_address ?? 'Unavailable'}
                                </p>
                                <p>
                                  CIDR: {address.cidr ?? 'Unavailable'}
                                </p>
                                <p>
                                  Usable hosts:{' '}
                                  {address.usable_host_count ?? 'Unavailable'}
                                </p>
                              </div>
                            ))}
                            <p>
                              <span className="text-slate-300">IPv6:</span>{' '}
                              {networkInterface.ipv6.length > 0
                                ? networkInterface.ipv6.join(', ')
                                : 'None reported'}
                            </p>
                            <p>
                              <span className="text-slate-300">MAC address:</span>{' '}
                              {networkInterface.mac_address ?? 'Unavailable'}
                            </p>
                            <p>
                              <span className="text-slate-300">MTU:</span>{' '}
                              {networkInterface.mtu ?? 'Unavailable'}
                            </p>
                            <p>
                              <span className="text-slate-300">Speed:</span>{' '}
                              {networkInterface.speed_mbps === null
                                ? 'Unavailable'
                                : `${networkInterface.speed_mbps} Mbps`}
                            </p>
                            <p>
                              <span className="text-slate-300">Link-local status:</span>{' '}
                              {networkInterface.ipv4_addresses.some(
                                (address) => address.is_link_local,
                              )
                                ? 'Present'
                                : 'Not present'}
                            </p>
                          </div>
                        </details>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      <section aria-labelledby="local-network-devices" className="space-y-4">
        <div>
          <div className="mb-2 flex items-center gap-2">
            <Router size={16} className="text-accent" />
            <h2
              id="local-network-devices"
              className="text-sm font-medium text-slate-200"
            >
              Local network devices
            </h2>
          </div>
          <p className="text-xs leading-5 text-muted">
            Select an active, configured IPv4 interface. A scan is limited to
            that interface&apos;s subnet and requires your confirmation.
          </p>
        </div>

        {targetsState.status === 'loading' && (
          <div
            aria-live="polite"
            className="rounded-lg border border-line bg-panel p-5 text-sm text-muted"
          >
            Loading eligible local network targets…
          </div>
        )}
        {targetsState.status === 'error' && (
          <div
            role="alert"
            className="rounded-lg border border-rose-400/20 bg-rose-400/[0.04] p-5 text-sm text-rose-200"
          >
            Unable to load scan targets: {targetsState.message}
          </div>
        )}

        {targetsState.status === 'loaded' && (
          <div className="space-y-4 rounded-lg border border-line bg-panel p-5">
            {targets.length === 0 ? (
              <div className="flex items-start gap-3 text-sm text-muted">
                <CircleHelp size={17} className="mt-0.5 shrink-0" />
                <p>
                  No active non-loopback interfaces with a valid, non-link-local
                  IPv4 configuration are available as scan targets.
                </p>
              </div>
            ) : (
              <>
                <div className="grid gap-4 md:grid-cols-2">
                  <label className="block">
                    <span className="mb-2 block text-xs font-medium text-slate-300">
                      Network interface
                    </span>
                    <select
                      value={selectedTargetKey}
                      onChange={(event) => {
                        setSelectedTargetKey(event.target.value)
                        setConfirmed(false)
                        setScanError(null)
                      }}
                      className="w-full rounded-md border border-line bg-canvas px-3 py-2.5 text-xs text-slate-200 outline-none focus:border-accent"
                    >
                      <option value="">Select an interface and IPv4 subnet</option>
                      {targets.map((target) => (
                        <option key={targetKey(target)} value={targetKey(target)}>
                          {target.interface_name} · {target.ipv4} ·{' '}
                          {target.target_subnet}
                          {!target.scan_allowed ? ' · Exceeds scan limit' : ''}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="block">
                    <span className="mb-2 block text-xs font-medium text-slate-300">
                      Discovery method
                    </span>
                    <select
                      value={method}
                      onChange={(event) => {
                        const value = event.target.value
                        if (value === 'active_arp' || value === 'arp_cache') {
                          setMethod(value)
                          setConfirmed(false)
                        }
                      }}
                      className="w-full rounded-md border border-line bg-canvas px-3 py-2.5 text-xs text-slate-200 outline-none focus:border-accent"
                    >
                      <option
                        value="active_arp"
                        disabled={
                          capabilities !== null &&
                          !capabilities.active_arp_available
                        }
                      >
                        Active ARP scan
                      </option>
                      <option
                        value="arp_cache"
                        disabled={
                          capabilities !== null &&
                          !capabilities.arp_cache_available
                        }
                      >
                        Existing ARP cache (no packets sent)
                      </option>
                    </select>
                  </label>
                </div>

                {selectedTarget !== undefined && (
                  <div className="rounded-md border border-line/80 bg-canvas/60 p-4">
                    <p className="mb-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">
                      Selected target subnet
                    </p>
                    <div className="grid gap-3 text-xs sm:grid-cols-2 xl:grid-cols-4">
                      <div>
                        <p className="text-muted">Interface / address</p>
                        <p className="mt-1 font-mono text-slate-200">
                          {selectedTarget.interface_name} · {selectedTarget.ipv4}
                        </p>
                      </div>
                      <div>
                        <p className="text-muted">CIDR / network</p>
                        <p className="mt-1 font-mono text-slate-200">
                          {selectedTarget.target_subnet}
                        </p>
                        <p className="mt-1 font-mono text-muted">
                          {selectedTarget.network_address}
                        </p>
                      </div>
                      <div>
                        <p className="text-muted">Subnet mask / broadcast</p>
                        <p className="mt-1 font-mono text-slate-200">
                          {selectedTarget.subnet_mask}
                        </p>
                        <p className="mt-1 font-mono text-muted">
                          {selectedTarget.broadcast_address}
                        </p>
                      </div>
                      <div>
                        <p className="text-muted">Usable host addresses</p>
                        <p className="mt-1 font-mono text-slate-200">
                          {selectedTarget.usable_host_count}
                        </p>
                      </div>
                    </div>
                    {!selectedTarget.scan_allowed && (
                      <p role="alert" className="mt-3 text-xs text-amber-200">
                        {selectedTarget.limitation ??
                          `This subnet exceeds the ${targetsState.value.hostLimit}-host scan limit.`}
                      </p>
                    )}
                  </div>
                )}

                {capabilitiesState.status === 'loading' && (
                  <p className="text-xs text-muted">
                    Checking packet capture and ARP-cache availability…
                  </p>
                )}
                {capabilitiesState.status === 'error' && (
                  <p role="alert" className="text-xs text-rose-200">
                    Scan capabilities are unavailable: {capabilitiesState.message}
                  </p>
                )}
                {capabilities !== null && (
                  <div className="space-y-2 text-xs">
                    {!capabilities.active_arp_available && (
                      <div className="flex items-start gap-2 rounded-md border border-amber-300/20 bg-amber-300/[0.04] p-3 text-amber-100/80">
                        <CircleAlert
                          size={15}
                          className="mt-0.5 shrink-0 text-amber-200"
                        />
                        <p>
                          Active ARP is unavailable: {capabilities.active_arp_message}
                        </p>
                      </div>
                    )}
                    {method === 'arp_cache' &&
                      capabilities.arp_cache_available && (
                        <p className="text-muted">
                          ARP-cache results are existing neighbor entries only;
                          they do not prove a device is currently online.
                        </p>
                      )}
                    {!capabilities.arp_cache_available && (
                      <p className="text-amber-200">
                        ARP-cache mode is unavailable: {capabilities.arp_cache_message}
                      </p>
                    )}
                  </div>
                )}

                <label className="flex items-start gap-3 text-xs leading-5 text-slate-300">
                  <input
                    type="checkbox"
                    checked={confirmed}
                    onChange={(event) => setConfirmed(event.target.checked)}
                    disabled={selectedTarget === undefined}
                    className="mt-1 accent-[#55d6a7]"
                  />
                  <span className="flex items-start gap-2">
                    <ShieldCheck
                      size={15}
                      className="mt-0.5 shrink-0 text-muted"
                    />
                    I own this network or have explicit authorization to assess
                    it, and confirm the selected subnet shown above.
                  </span>
                </label>

                {scanError !== null && (
                  <div
                    role="alert"
                    className="rounded-md border border-rose-400/20 bg-rose-400/[0.04] p-3 text-xs text-rose-200"
                  >
                    {scanError}
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={() => void beginScan()}
                    disabled={
                      selectedTarget === undefined ||
                      !selectedTarget.scan_allowed ||
                      !confirmed ||
                      startingScan ||
                      activeScanId !== null ||
                      capabilitiesState.status !== 'loaded' ||
                      (method === 'active_arp' &&
                        !capabilities?.active_arp_available) ||
                      (method === 'arp_cache' &&
                        !capabilities?.arp_cache_available)
                    }
                    className="inline-flex items-center gap-2 rounded-md bg-accent px-3 py-2.5 text-xs font-semibold text-[#07150f] transition hover:bg-[#6ee3b8] disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <Network size={14} />
                    {scanJob !== null &&
                    ['completed', 'failed', 'cancelled'].includes(scanJob.status)
                      ? 'Rescan'
                      : 'Scan subnet'}
                  </button>
                  {activeScanId !== null && (
                    <button
                      type="button"
                      onClick={() => void cancelScan()}
                      disabled={
                        scanJob?.status === 'cancelling' ||
                        scanJob?.status === 'queued'
                      }
                      className="inline-flex items-center gap-2 rounded-md border border-line px-3 py-2.5 text-xs font-medium text-slate-300 hover:border-slate-500 disabled:cursor-wait disabled:opacity-50"
                    >
                      <Square size={13} />
                      {scanJob?.status === 'cancelling'
                        ? 'Cancelling…'
                        : 'Cancel scan'}
                    </button>
                  )}
                  {scanJob !== null && (
                    <p className="text-[11px] text-muted">
                      Last scan started {formatTimestamp(scanJob.started_at)}
                    </p>
                  )}
                </div>
              </>
            )}
          </div>
        )}

        {scanJob !== null && (
          <div className="space-y-4 rounded-lg border border-line bg-panel p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <p className="text-sm font-medium text-slate-100">
                  {scanJob.target_subnet}
                </p>
                <p className="mt-1 text-xs text-muted">
                  {scanJob.method === 'active_arp'
                    ? 'Active ARP scan'
                    : 'Existing ARP cache'}
                  {' · '}
                  {scanJob.devices.length} discovered{' '}
                  {scanJob.devices.length === 1 ? 'device' : 'devices'}
                </p>
              </div>
              <span
                className={`rounded border px-2 py-1 text-[10px] uppercase tracking-[0.1em] ${
                  scanJob.status === 'completed'
                    ? 'border-accent/20 bg-accent/[0.06] text-accent'
                    : scanJob.status === 'failed'
                      ? 'border-rose-400/20 bg-rose-400/[0.04] text-rose-200'
                      : scanJob.status === 'cancelled'
                        ? 'border-slate-500/30 bg-slate-500/[0.05] text-slate-300'
                        : 'border-amber-300/20 bg-amber-300/[0.04] text-amber-200'
                }`}
              >
                {scanJob.status}
              </span>
            </div>

            {['queued', 'scanning', 'cancelling'].includes(scanJob.status) && (
              <div>
                <div className="mb-2 flex items-center justify-between text-[11px] text-muted">
                  <span aria-live="polite">{scanJob.progress_message}</span>
                  <span>{scanJob.progress}%</span>
                </div>
                <div
                  role="progressbar"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={scanJob.progress}
                  className="h-1.5 overflow-hidden rounded-full bg-slate-800"
                >
                  <div
                    className="h-full rounded-full bg-accent transition-[width]"
                    style={{ width: `${scanJob.progress}%` }}
                  />
                </div>
              </div>
            )}

            {scanJob.status === 'failed' && (
              <div
                role="alert"
                className="rounded-md border border-rose-400/20 bg-rose-400/[0.04] p-3 text-xs text-rose-200"
              >
                {scanJob.error ?? 'The scan failed without returning results.'}
              </div>
            )}

            {scanJob.devices.length === 0 &&
              scanJob.status === 'completed' && (
                <div className="flex items-start gap-3 rounded-md border border-line/80 p-4">
                  <CircleHelp size={16} className="mt-0.5 shrink-0 text-muted" />
                  <p className="text-xs leading-5 text-muted">
                    {scanJob.method === 'active_arp'
                      ? 'No ARP replies were observed. Devices may be offline, asleep, or configured not to answer ARP.'
                      : 'The selected subnet has no matching entries in the existing ARP cache. This does not mean the subnet has no devices.'}
                  </p>
                </div>
              )}

            {scanJob.status === 'cancelled' &&
              scanJob.devices.length === 0 && (
                <p className="text-xs text-muted">
                  The scan was cancelled before any devices were observed.
                </p>
              )}

            {scanJob.devices.length > 0 && (
              <div className="overflow-x-auto rounded-md border border-line">
                <table className="w-full min-w-[760px] border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-line text-[10px] uppercase tracking-[0.12em] text-muted">
                      <th scope="col" className="px-4 py-3 font-medium">
                        IP address
                      </th>
                      <th scope="col" className="px-4 py-3 font-medium">
                        MAC address
                      </th>
                      <th scope="col" className="px-4 py-3 font-medium">
                        Hostname
                      </th>
                      <th scope="col" className="px-4 py-3 font-medium">
                        Discovery method
                      </th>
                      <th scope="col" className="px-4 py-3 font-medium">
                        First discovered
                      </th>
                      <th scope="col" className="px-4 py-3 font-medium">
                        Last seen
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {scanJob.devices.map((device) => (
                      <tr key={device.ipv4} className="text-slate-300">
                        <td className="px-4 py-3 font-mono text-slate-100">
                          {device.ipv4}
                        </td>
                        <td className="px-4 py-3 font-mono">
                          {device.mac_address ?? 'Unavailable'}
                        </td>
                        <td className="px-4 py-3">
                          {device.hostname ?? 'Not resolved'}
                        </td>
                        <td className="px-4 py-3">
                          <span
                            className={`inline-flex items-center gap-2 ${
                              device.discovery_method === 'active_arp'
                                ? 'text-accent'
                                : 'text-slate-300'
                            }`}
                          >
                            <StatusDot
                              active={device.discovery_method === 'active_arp'}
                            />
                            {device.discovery_method === 'active_arp'
                              ? 'Active ARP'
                              : 'ARP cache'}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-muted">
                          {formatTimestamp(device.first_discovered_at)}
                        </td>
                        <td className="px-4 py-3 text-muted">
                          {formatTimestamp(device.last_seen_at)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {scanJob.method === 'arp_cache' && (
                  <p className="border-t border-line px-4 py-3 text-[11px] text-muted">
                    ARP-cache entries are not active scan replies. First/last
                    discovery timestamps are unavailable without stored scan
                    history.
                  </p>
                )}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  )
}
