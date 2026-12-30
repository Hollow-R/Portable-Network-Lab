import { useEffect, useRef, useState } from 'react'
import { RefreshCw } from 'lucide-react'

import {
  cancelNetworkScan,
  getNetworkInterfaces,
  getNetworkTargets,
  getScanCapabilities,
  isAbortError,
  startNetworkScan,
} from '../services/api'
import { useScanSession } from '../contexts/ScanSessionContext'
import { InterfaceOverview } from '../components/discovery/InterfaceOverview'
import { LocalNetworkDiscoverySection } from '../components/discovery/LocalNetworkDiscoverySection'
import { NetworkInterfacesSection } from '../components/discovery/NetworkInterfacesSection'
import type { LoadState } from '../components/discovery/types'
import { targetKey } from '../components/discovery/utils'
import type {
  DiscoveryMethod,
  NetworkInterface,
  NetworkTarget,
  ScanCapabilities,
} from '../types/api'

function interfaceIsLoopback(networkInterface: NetworkInterface): boolean {
  return (
    networkInterface.interface_type === 'loopback' ||
    networkInterface.is_loopback === true
  )
}

export function NetworkDiscovery() {
  const { scanJob, setScanJob, scanError, setScanError } = useScanSession()
  const refreshController = useRef<AbortController | null>(null)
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
  const [startingScan, setStartingScan] = useState(false)

  async function refreshInterfaces(signal?: AbortSignal) {
    setInterfacesState({ status: 'loading' })
    try {
      const response = await getNetworkInterfaces(signal)
      if (signal?.aborted) {
        return
      }
      setInterfacesState({ status: 'loaded', value: response.interfaces })
    } catch (error) {
      if (signal?.aborted || isAbortError(error)) {
        return
      }
      setInterfacesState({
        status: 'error',
        message:
          error instanceof Error ? error.message : 'An unexpected error occurred.',
      })
    }
  }

  async function refreshTargets(signal?: AbortSignal) {
    setTargetsState({ status: 'loading' })
    try {
      const response = await getNetworkTargets(signal)
      if (signal?.aborted) {
        return
      }
      setTargetsState({
        status: 'loaded',
        value: { targets: response.targets, hostLimit: response.host_limit },
      })
    } catch (error) {
      if (signal?.aborted || isAbortError(error)) {
        return
      }
      setTargetsState({
        status: 'error',
        message:
          error instanceof Error ? error.message : 'An unexpected error occurred.',
      })
    }
  }

  async function refreshCapabilities(signal?: AbortSignal) {
    setCapabilitiesState({ status: 'loading' })
    try {
      const response = await getScanCapabilities(signal)
      if (signal?.aborted) {
        return
      }
      setCapabilitiesState({
        status: 'loaded',
        value: response,
      })
    } catch (error) {
      if (signal?.aborted || isAbortError(error)) {
        return
      }
      setCapabilitiesState({
        status: 'error',
        message:
          error instanceof Error ? error.message : 'An unexpected error occurred.',
      })
    }
  }

  function refreshAll() {
    refreshController.current?.abort()
    const controller = new AbortController()
    refreshController.current = controller
    void Promise.all([
      refreshInterfaces(controller.signal),
      refreshTargets(controller.signal),
      refreshCapabilities(controller.signal),
    ]).finally(() => {
      if (refreshController.current === controller) {
        refreshController.current = null
      }
    })
  }

  useEffect(() => {
    refreshAll()
    return () => refreshController.current?.abort()
  }, [])

  const activeScanId =
    scanJob !== null &&
    ['queued', 'scanning', 'cancelling'].includes(scanJob.status)
      ? scanJob.scan_id
      : null

  const interfaces =
    interfacesState.status === 'loaded' ? interfacesState.value : []
  const targets =
    targetsState.status === 'loaded' ? targetsState.value.targets : []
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
          onClick={refreshAll}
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

      <InterfaceOverview
        stats={stats}
        loaded={interfacesState.status === 'loaded'}
        unknownActive={unknownActive}
      />
      <NetworkInterfacesSection state={interfacesState} />

      <LocalNetworkDiscoverySection
        targetsState={targetsState}
        capabilitiesState={capabilitiesState}
        selectedTargetKey={selectedTargetKey}
        selectedTarget={selectedTarget}
        method={method}
        confirmed={confirmed}
        startingScan={startingScan}
        activeScanId={activeScanId}
        scanJob={scanJob}
        scanError={scanError}
        onSelectTarget={(key) => {
          setSelectedTargetKey(key)
          setConfirmed(false)
          setScanError(null)
        }}
        onSelectMethod={(value) => {
          setMethod(value)
          setConfirmed(false)
        }}
        onConfirmChange={setConfirmed}
        onStartScan={() => void beginScan()}
        onCancelScan={() => void cancelScan()}
      />

    </div>
  )
}
