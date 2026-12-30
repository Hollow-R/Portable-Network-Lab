import {
  CircleAlert,
  CircleHelp,
  Network,
  Router,
  ShieldCheck,
  Square,
} from 'lucide-react'

import type {
  DiscoveryMethod,
  NetworkScanResponse,
  NetworkTarget,
  ScanCapabilities,
} from '../../types/api'
import type { LoadState } from './types'
import { StatusDot } from './StatusDot'
import { targetKey } from './utils'

interface TargetList {
  targets: NetworkTarget[]
  hostLimit: number
}

interface LocalNetworkDiscoverySectionProps {
  targetsState: LoadState<TargetList>
  capabilitiesState: LoadState<ScanCapabilities>
  selectedTargetKey: string
  selectedTarget: NetworkTarget | undefined
  method: DiscoveryMethod
  confirmed: boolean
  startingScan: boolean
  activeScanId: string | null
  scanJob: NetworkScanResponse | null
  scanError: string | null
  onSelectTarget: (key: string) => void
  onSelectMethod: (method: DiscoveryMethod) => void
  onConfirmChange: (confirmed: boolean) => void
  onStartScan: () => void
  onCancelScan: () => void
}

function formatTimestamp(timestamp: string | null): string {
  return timestamp === null ? 'Unavailable' : new Date(timestamp).toLocaleString()
}

export function LocalNetworkDiscoverySection({
  targetsState,
  capabilitiesState,
  selectedTargetKey,
  selectedTarget,
  method,
  confirmed,
  startingScan,
  activeScanId,
  scanJob,
  scanError,
  onSelectTarget,
  onSelectMethod,
  onConfirmChange,
  onStartScan,
  onCancelScan,
}: LocalNetworkDiscoverySectionProps) {
  const targets =
    targetsState.status === 'loaded' ? targetsState.value.targets : []
  const capabilities =
    capabilitiesState.status === 'loaded' ? capabilitiesState.value : null

  return (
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
                    onChange={(event) => onSelectTarget(event.target.value)}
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
                      if (
                        event.target.value === 'active_arp' ||
                        event.target.value === 'arp_cache'
                      ) {
                        onSelectMethod(event.target.value)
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
                        Active ARP is unavailable:{' '}
                        {capabilities.active_arp_message}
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
                      ARP-cache mode is unavailable:{' '}
                      {capabilities.arp_cache_message}
                    </p>
                  )}
                </div>
              )}

              <label className="flex items-start gap-3 text-xs leading-5 text-slate-300">
                <input
                  type="checkbox"
                  checked={confirmed}
                  onChange={(event) => onConfirmChange(event.target.checked)}
                  disabled={selectedTarget === undefined}
                  className="mt-1 accent-[#55d6a7]"
                />
                <span className="flex items-start gap-2">
                  <ShieldCheck
                    size={15}
                    className="mt-0.5 shrink-0 text-muted"
                  />
                  I own this network or have explicit authorization to assess it,
                  and confirm the selected subnet shown above.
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
                  onClick={onStartScan}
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
                    onClick={onCancelScan}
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

          {scanJob.devices.length === 0 && scanJob.status === 'completed' && (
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
                    <tr
                      key={`${device.ipv4}|${device.mac_address ?? 'unknown'}|${device.discovery_method}`}
                      className="text-slate-300"
                    >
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
  )
}
