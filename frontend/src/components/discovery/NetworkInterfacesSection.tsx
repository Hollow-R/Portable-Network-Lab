import { CircleAlert, Network } from 'lucide-react'

import type { NetworkInterface } from '../../types/api'
import type { LoadState } from './types'
import { StatusDot } from './StatusDot'

function classificationLabel(value: NetworkInterface['interface_type']): string {
  return value.charAt(0).toUpperCase() + value.slice(1)
}

export function NetworkInterfacesSection({
  state,
}: {
  state: LoadState<NetworkInterface[]>
}) {
  const interfaces = state.status === 'loaded' ? state.value : []
  const linkLocalCount = interfaces.reduce(
    (count, item) =>
      count + item.ipv4_addresses.filter((address) => address.is_link_local).length,
    0,
  )

  return (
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
            {linkLocalCount === 1 ? 'address was' : 'addresses were'} reported in
            the 169.254.0.0/16 range. This can mean the interface did not obtain
            a normal DHCP IPv4 configuration; it is informational and does not
            by itself indicate a network failure.
          </p>
        </div>
      )}

      {state.status === 'loading' && (
        <div
          aria-live="polite"
          className="rounded-lg border border-line bg-panel p-5 text-sm text-muted"
        >
          Reading network interface information…
        </div>
      )}

      {state.status === 'error' && (
        <div
          role="alert"
          className="rounded-lg border border-rose-400/20 bg-rose-400/[0.04] p-5 text-sm text-rose-200"
        >
          Unable to load interfaces: {state.message}
        </div>
      )}

      {state.status === 'loaded' && interfaces.length === 0 && (
        <div className="rounded-lg border border-line bg-panel p-5 text-sm text-muted">
          The operating system did not report any network interfaces.
        </div>
      )}

      {state.status === 'loaded' && interfaces.length > 0 && (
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
                    <td className="px-4 py-4">{networkInterface.mtu ?? '—'}</td>
                    <td className="px-4 py-4">
                      <details>
                        <summary className="cursor-pointer text-accent marker:text-muted hover:text-white">
                          View
                        </summary>
                        <div className="mt-3 min-w-64 space-y-2 text-[11px] leading-5 text-muted">
                          <p>
                            <span className="text-slate-300">
                              Classification:
                            </span>{' '}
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
                              <p>CIDR: {address.cidr ?? 'Unavailable'}</p>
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
                            <span className="text-slate-300">
                              Link-local status:
                            </span>{' '}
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
  )
}
