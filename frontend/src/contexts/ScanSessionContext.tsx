import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useState,
  type Dispatch,
  type ReactNode,
  type SetStateAction,
} from 'react'

import { SCAN_POLL_INTERVAL_MS } from '../config'
import { ApiHttpError, getNetworkScan, isAbortError } from '../services/api'
import type { NetworkScanResponse } from '../types/api'

interface ScanSessionContextValue {
  scanJob: NetworkScanResponse | null
  setScanJob: Dispatch<SetStateAction<NetworkScanResponse | null>>
  scanError: string | null
  setScanError: Dispatch<SetStateAction<string | null>>
}

const ScanSessionContext = createContext<ScanSessionContextValue | null>(null)

function isScanActive(
  scan: NetworkScanResponse | null,
): scan is NetworkScanResponse {
  return (
    scan !== null &&
    ['queued', 'scanning', 'cancelling'].includes(scan.status)
  )
}

export function ScanSessionProvider({ children }: { children: ReactNode }) {
  const [scanJob, setScanJob] = useState<NetworkScanResponse | null>(null)
  const [scanError, setScanError] = useState<string | null>(null)
  const activeScanId = isScanActive(scanJob) ? scanJob.scan_id : null

  useEffect(() => {
    if (activeScanId === null) {
      return
    }
    const scanId = activeScanId

    const controller = new AbortController()
    let timer: number | undefined

    async function pollScan() {
      try {
        const result = await getNetworkScan(scanId, controller.signal)
        setScanJob((current) =>
          current?.scan_id === scanId ? result : current,
        )
        setScanError(null)
      } catch (error) {
        if (controller.signal.aborted || isAbortError(error)) {
          return
        }
        if (error instanceof ApiHttpError && error.status === 404) {
          setScanJob((current) =>
            current?.scan_id === scanId ? null : current,
          )
          setScanError(
            'This scan is no longer available; its in-memory history may have expired.',
          )
          return
        }
        setScanError(
          error instanceof Error
            ? `Unable to refresh scan progress: ${error.message}`
            : 'Unable to refresh scan progress. The scan will be retried.',
        )
      }

      if (!controller.signal.aborted) {
        timer = window.setTimeout(() => void pollScan(), SCAN_POLL_INTERVAL_MS)
      }
    }

    timer = window.setTimeout(() => void pollScan(), SCAN_POLL_INTERVAL_MS)
    return () => {
      controller.abort()
      if (timer !== undefined) {
        window.clearTimeout(timer)
      }
    }
  }, [activeScanId])

  const value = useMemo(
    () => ({ scanJob, setScanJob, scanError, setScanError }),
    [scanJob, scanError],
  )

  return (
    <ScanSessionContext.Provider value={value}>
      {children}
    </ScanSessionContext.Provider>
  )
}

export function useScanSession(): ScanSessionContextValue {
  const context = useContext(ScanSessionContext)
  if (context === null) {
    throw new Error('useScanSession must be used inside ScanSessionProvider.')
  }
  return context
}
