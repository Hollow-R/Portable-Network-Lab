import type {
  HealthResponse,
  NetworkInterfacesResponse,
  NetworkScanRequest,
  NetworkScanResponse,
  NetworkTargetsResponse,
  ScanCapabilities,
} from '../types/api'

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? ''

async function throwApiError(
  response: Response,
  operation: string,
): Promise<never> {
  let detail: string | undefined
  try {
    const body: unknown = await response.json()
    if (
      body !== null &&
      typeof body === 'object' &&
      'detail' in body &&
      typeof body.detail === 'string'
    ) {
      detail = body.detail
    }
  } catch (error) {
    if (!(error instanceof SyntaxError)) {
      throw error
    }
  }

  throw new Error(detail ?? `${operation} (${response.status})`)
}

export async function getHealth(): Promise<HealthResponse> {
  const response = await fetch(`${API_BASE_URL}/api/health`)

  if (!response.ok) {
    await throwApiError(response, 'API health check failed')
  }

  return (await response.json()) as HealthResponse
}

export async function getNetworkInterfaces(): Promise<NetworkInterfacesResponse> {
  const response = await fetch(`${API_BASE_URL}/api/network/interfaces`)

  if (!response.ok) {
    await throwApiError(response, 'Network interface request failed')
  }

  return (await response.json()) as NetworkInterfacesResponse
}

export async function getNetworkTargets(): Promise<NetworkTargetsResponse> {
  const response = await fetch(`${API_BASE_URL}/api/network/discovery/targets`)

  if (!response.ok) {
    await throwApiError(response, 'Network target request failed')
  }

  return (await response.json()) as NetworkTargetsResponse
}

export async function getScanCapabilities(): Promise<ScanCapabilities> {
  const response = await fetch(
    `${API_BASE_URL}/api/network/discovery/capabilities`,
  )

  if (!response.ok) {
    await throwApiError(response, 'Scan capability request failed')
  }

  return (await response.json()) as ScanCapabilities
}

export async function startNetworkScan(
  request: NetworkScanRequest,
): Promise<NetworkScanResponse> {
  const response = await fetch(`${API_BASE_URL}/api/network/discovery/scans`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(request),
  })

  if (!response.ok) {
    await throwApiError(response, 'Scan request failed')
  }

  return (await response.json()) as NetworkScanResponse
}

export async function getNetworkScan(
  scanId: string,
): Promise<NetworkScanResponse> {
  const response = await fetch(
    `${API_BASE_URL}/api/network/discovery/scans/${encodeURIComponent(scanId)}`,
  )

  if (!response.ok) {
    await throwApiError(response, 'Scan status request failed')
  }

  return (await response.json()) as NetworkScanResponse
}

export async function cancelNetworkScan(
  scanId: string,
): Promise<NetworkScanResponse> {
  const response = await fetch(
    `${API_BASE_URL}/api/network/discovery/scans/${encodeURIComponent(scanId)}/cancel`,
    { method: 'POST' },
  )

  if (!response.ok) {
    await throwApiError(response, 'Scan cancellation failed')
  }

  return (await response.json()) as NetworkScanResponse
}
