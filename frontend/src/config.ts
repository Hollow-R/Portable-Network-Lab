const DEFAULT_REQUEST_TIMEOUT_MS = 10_000
const DEFAULT_SCAN_POLL_INTERVAL_MS = 750

function readIntegerSetting(
  name: string,
  value: string | undefined,
  fallback: number,
  minimum: number,
  maximum: number,
): number {
  if (value === undefined || value.trim() === '') {
    return fallback
  }

  const parsed = Number(value)
  if (
    !Number.isInteger(parsed) ||
    parsed < minimum ||
    parsed > maximum
  ) {
    throw new Error(`${name} must be an integer from ${minimum} to ${maximum}.`)
  }
  return parsed
}

function readApiBaseUrl(value: string | undefined): string {
  if (value === undefined || value.trim() === '') {
    return ''
  }

  let url: URL
  try {
    url = new URL(value)
  } catch (error) {
    if (error instanceof TypeError) {
      throw new Error('VITE_API_BASE_URL must be an absolute HTTP(S) origin.')
    }
    throw error
  }

  if (
    !['http:', 'https:'].includes(url.protocol) ||
    url.pathname !== '/' ||
    url.search ||
    url.hash ||
    url.username ||
    url.password
  ) {
    throw new Error('VITE_API_BASE_URL must be an absolute HTTP(S) origin.')
  }
  return url.origin
}

export const API_BASE_URL = readApiBaseUrl(
  import.meta.env.VITE_API_BASE_URL,
)

export const API_REQUEST_TIMEOUT_MS = readIntegerSetting(
  'VITE_API_TIMEOUT_MS',
  import.meta.env.VITE_API_TIMEOUT_MS,
  DEFAULT_REQUEST_TIMEOUT_MS,
  1_000,
  120_000,
)

export const SCAN_POLL_INTERVAL_MS = readIntegerSetting(
  'VITE_SCAN_POLL_INTERVAL_MS',
  import.meta.env.VITE_SCAN_POLL_INTERVAL_MS,
  DEFAULT_SCAN_POLL_INTERVAL_MS,
  100,
  10_000,
)
