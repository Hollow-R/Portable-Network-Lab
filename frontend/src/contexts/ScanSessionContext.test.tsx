import { act, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { useState } from 'react'

import { ScanSessionProvider, useScanSession } from './ScanSessionContext'
import {
  ApiHttpError,
  ApiNetworkError,
  getNetworkScan,
} from '../services/api'
import type { NetworkScanResponse } from '../types/api'

vi.mock('../services/api', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../services/api')>()
  return { ...actual, getNetworkScan: vi.fn() }
})

function createScan(status: NetworkScanResponse['status']): NetworkScanResponse {
  return {
    scan_id: 'scan-1',
    interface_name: 'Ethernet',
    ipv4: '192.168.1.8',
    target_subnet: '192.168.1.0/24',
    method: 'arp_cache',
    status,
    progress: status === 'completed' ? 100 : 0,
    progress_message: status === 'completed' ? 'Scan complete' : 'Queued',
    started_at: '2025-01-01T00:00:00Z',
    completed_at: status === 'completed' ? '2025-01-01T00:00:01Z' : null,
    devices: [],
    error: null,
  }
}

function ScanView() {
  const { scanJob, scanError, setScanJob } = useScanSession()
  return (
    <div>
      <button type="button" onClick={() => setScanJob(createScan('queued'))}>
        Start scan
      </button>
      <p>{scanJob?.status ?? 'No scan'}</p>
      {scanError !== null && <p role="alert">{scanError}</p>}
    </div>
  )
}

function Harness() {
  const [showScan, setShowScan] = useState(true)
  return (
    <ScanSessionProvider>
      <button type="button" onClick={() => setShowScan((value) => !value)}>
        Change page
      </button>
      {showScan ? <ScanView /> : <p>Other page</p>}
    </ScanSessionProvider>
  )
}

describe('ScanSessionProvider', () => {
  afterEach(() => vi.useRealTimers())

  it('keeps polling and restores the scan after its page unmounts', async () => {
    vi.useFakeTimers()
    vi.mocked(getNetworkScan).mockResolvedValue(createScan('completed'))
    render(<Harness />)

    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }))
    fireEvent.click(screen.getByRole('button', { name: 'Change page' }))
    expect(screen.getByText('Other page')).toBeInTheDocument()

    await act(async () => {
      await vi.advanceTimersByTimeAsync(750)
    })

    expect(getNetworkScan).toHaveBeenCalledWith(
      'scan-1',
      expect.any(AbortSignal),
    )
    fireEvent.click(screen.getByRole('button', { name: 'Change page' }))
    expect(screen.getByText('completed')).toBeInTheDocument()
  })

  it('retries transient poll failures without marking the scan failed', async () => {
    vi.useFakeTimers()
    vi.mocked(getNetworkScan)
      .mockRejectedValueOnce(new ApiNetworkError('polling'))
      .mockResolvedValueOnce(createScan('completed'))
    render(<Harness />)
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }))

    await act(async () => {
      await vi.advanceTimersByTimeAsync(750)
    })
    expect(screen.getByText('queued')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Unable to refresh scan progress',
    )

    await act(async () => {
      await vi.advanceTimersByTimeAsync(750)
    })
    expect(screen.getByText('completed')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('reports expired scan history separately from scan failure', async () => {
    vi.useFakeTimers()
    vi.mocked(getNetworkScan).mockRejectedValue(
      new ApiHttpError('The requested scan was not found.', 404),
    )
    render(<Harness />)
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }))

    await act(async () => {
      await vi.advanceTimersByTimeAsync(750)
    })

    expect(screen.getByText('No scan')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent(
      'This scan is no longer available',
    )
  })
})
