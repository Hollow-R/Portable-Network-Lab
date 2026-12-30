import {
  API_BASE_URL,
  API_REQUEST_TIMEOUT_MS,
} from '../config'
import type {
  HealthResponse,
  NetworkInterfacesResponse,
  NetworkScanRequest,
  NetworkScanResponse,
  NetworkTargetsResponse,
  ScanCapabilities,
} from '../types/api'
import {
  isHealthResponse,
  isNetworkInterfacesResponse,
  isNetworkScanResponse,
  isNetworkTargetsResponse,
  isScanCapabilities,
} from './apiValidation'

export class ApiHttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message)
    this.name = 'ApiHttpError'
  }
}

export class ApiNetworkError extends Error {
  constructor(operation: string, options?: ErrorOptions) {
    super(`Could not reach the backend while ${operation}.`, options)
    this.name = 'ApiNetworkError'
  }
}

export class ApiTimeoutError extends Error {
  constructor(operation: string) {
    super(`The backend request timed out while ${operation}.`)
    this.name = 'ApiTimeoutError'
  }
}

export class ApiResponseError extends Error {
  constructor(operation: string) {
    super(`The backend returned an invalid response while ${operation}.`)
    this.name = 'ApiResponseError'
  }
}

export function isAbortError(error: unknown): error is Error {
  return error instanceof Error && error.name === 'AbortError'
}

interface RequestOptions {
  signal?: AbortSignal
  method?: 'GET' | 'POST'
  headers?: HeadersInit
  body?: string
}

type ResponseGuard<T> = (value: unknown) => value is T

function extractErrorDetail(body: string): string | undefined {
  if (body === '') {
    return undefined
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch (error) {
    if (error instanceof SyntaxError) {
      return undefined
    }
    throw error
  }

  if (
    parsed !== null &&
    typeof parsed === 'object' &&
    !Array.isArray(parsed) &&
    'detail' in parsed &&
    typeof parsed.detail === 'string'
  ) {
    return parsed.detail
  }
  return undefined
}

function requestFailure(
  error: unknown,
  operation: string,
  callerSignal: AbortSignal | undefined,
  didTimeout: boolean,
): Error {
  if (callerSignal?.aborted && error instanceof Error) {
    return error
  }
  if (didTimeout) {
    return new ApiTimeoutError(operation)
  }
  if (isAbortError(error)) {
    return error
  }
  return new ApiNetworkError(operation, {
    cause: error instanceof Error ? error : undefined,
  })
}

async function requestJson<T>(
  path: string,
  operation: string,
  guard: ResponseGuard<T>,
  options: RequestOptions = {},
): Promise<T> {
  const controller = new AbortController()
  let timedOut = false
  const timeoutId = globalThis.setTimeout(() => {
    timedOut = true
    controller.abort()
  }, API_REQUEST_TIMEOUT_MS)
  const abortFromCaller = () => controller.abort(options.signal?.reason)

  if (options.signal?.aborted) {
    abortFromCaller()
  } else {
    options.signal?.addEventListener('abort', abortFromCaller, { once: true })
  }

  try {
    let response: Response
    try {
      response = await fetch(`${API_BASE_URL}${path}`, {
        method: options.method ?? 'GET',
        headers: options.headers,
        body: options.body,
        signal: controller.signal,
      })
    } catch (error) {
      throw requestFailure(error, operation, options.signal, timedOut)
    }

    if (!response.ok) {
      let body: string
      try {
        body = await response.text()
      } catch (error) {
        throw requestFailure(error, operation, options.signal, timedOut)
      }
      throw new ApiHttpError(
        extractErrorDetail(body) ?? `${operation} (${response.status})`,
        response.status,
      )
    }

    let body: unknown
    try {
      body = await response.json()
    } catch (error) {
      if (error instanceof SyntaxError) {
        throw new ApiResponseError(operation)
      }
      throw requestFailure(error, operation, options.signal, timedOut)
    }

    if (!guard(body)) {
      throw new ApiResponseError(operation)
    }
    return body
  } finally {
    globalThis.clearTimeout(timeoutId)
    options.signal?.removeEventListener('abort', abortFromCaller)
  }
}

export function getHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return requestJson(
    '/api/health',
    'checking API health',
    isHealthResponse,
    { signal },
  )
}

export function getNetworkInterfaces(
  signal?: AbortSignal,
): Promise<NetworkInterfacesResponse> {
  return requestJson(
    '/api/network/interfaces',
    'loading network interfaces',
    isNetworkInterfacesResponse,
    { signal },
  )
}

export function getNetworkTargets(
  signal?: AbortSignal,
): Promise<NetworkTargetsResponse> {
  return requestJson(
    '/api/network/discovery/targets',
    'loading network targets',
    isNetworkTargetsResponse,
    { signal },
  )
}

export function getScanCapabilities(
  signal?: AbortSignal,
): Promise<ScanCapabilities> {
  return requestJson(
    '/api/network/discovery/capabilities',
    'checking scan capabilities',
    isScanCapabilities,
    { signal },
  )
}

export function startNetworkScan(
  request: NetworkScanRequest,
  signal?: AbortSignal,
): Promise<NetworkScanResponse> {
  return requestJson(
    '/api/network/discovery/scans',
    'starting the scan',
    isNetworkScanResponse,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
      signal,
    },
  )
}

export function getNetworkScan(
  scanId: string,
  signal?: AbortSignal,
): Promise<NetworkScanResponse> {
  return requestJson(
    `/api/network/discovery/scans/${encodeURIComponent(scanId)}`,
    'checking scan status',
    isNetworkScanResponse,
    { signal },
  )
}

export function cancelNetworkScan(
  scanId: string,
  signal?: AbortSignal,
): Promise<NetworkScanResponse> {
  return requestJson(
    `/api/network/discovery/scans/${encodeURIComponent(scanId)}/cancel`,
    'cancelling the scan',
    isNetworkScanResponse,
    { method: 'POST', signal },
  )
}
