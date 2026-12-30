import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import {
  ApiHttpError,
  getHealth,
  getNetworkInterfaces,
  getNetworkTargets,
  getScanCapabilities,
} from './services/api'
import type { HealthResponse } from './types/api'
import type {
  NetworkInterfacesResponse,
  NetworkTargetsResponse,
  ScanCapabilities,
} from './types/api'
import App from './App'

vi.mock('./services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./services/api')>()
  return {
    ...actual,
    getHealth: vi.fn(),
    getNetworkInterfaces: vi.fn(),
    getNetworkTargets: vi.fn(),
    getScanCapabilities: vi.fn(),
  }
})

const interfaceResponse: NetworkInterfacesResponse = {
  interfaces: [
    {
      name: 'Ethernet',
      is_up: true,
      ipv4: '192.168.1.8',
      ipv4_addresses: [
        {
          address: '192.168.1.8',
          subnet_mask: '255.255.255.0',
          broadcast: '192.168.1.255',
          is_link_local: false,
          cidr: '192.168.1.8/24',
          network_address: '192.168.1.0',
          network_broadcast: '192.168.1.255',
          usable_host_count: 254,
        },
      ],
      ipv6: [],
      mac_address: '00:11:22:33:44:55',
      subnet_mask: '255.255.255.0',
      broadcast: '192.168.1.255',
      mtu: 1500,
      speed_mbps: 1000,
      is_loopback: false,
      interface_type: 'physical',
    },
  ],
}

const targetResponse: NetworkTargetsResponse = {
  targets: [],
  host_limit: 256,
}

const capabilityResponse: ScanCapabilities = {
  scapy_available: true,
  npcap_installed: true,
  elevated: true,
  active_arp_available: true,
  active_arp_message: null,
  arp_cache_available: true,
  arp_cache_message: null,
  host_limit: 256,
}

describe('application network discovery', () => {
  beforeEach(() => {
    vi.mocked(getHealth).mockResolvedValue({ status: 'ok' })
    vi.mocked(getNetworkInterfaces).mockResolvedValue(interfaceResponse)
    vi.mocked(getNetworkTargets).mockResolvedValue(targetResponse)
    vi.mocked(getScanCapabilities).mockResolvedValue(capabilityResponse)
  })

  it('displays interface information returned by the backend', async () => {
    render(<App />)
    fireEvent.click(screen.getByRole('button', { name: 'Network Discovery' }))

    expect(await screen.findByText('Ethernet')).toBeInTheDocument()
    expect(screen.getAllByText('192.168.1.8').length).toBeGreaterThan(0)
    expect(
      screen.getAllByText('00:11:22:33:44:55').length,
    ).toBeGreaterThan(0)
  })

  it('shows backend HTTP errors distinctly on the dashboard', async () => {
    vi.mocked(getHealth).mockRejectedValue(
      new ApiHttpError('Health endpoint returned 503', 503),
    )
    render(<App />)

    expect(
      await screen.findByText('Unavailable · Health endpoint returned 503'),
    ).toBeInTheDocument()
  })

  it('aborts the health request when leaving the dashboard', () => {
    let requestSignal: AbortSignal | undefined
    vi.mocked(getHealth).mockImplementationOnce((signal) => {
      requestSignal = signal
      return new Promise<HealthResponse>(() => {})
    })
    render(<App />)

    fireEvent.click(screen.getByRole('button', { name: 'Network Discovery' }))

    expect(requestSignal?.aborted).toBe(true)
  })
})
