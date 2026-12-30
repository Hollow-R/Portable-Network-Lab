import { afterEach, describe, expect, it, vi } from 'vitest'

afterEach(() => {
  vi.unstubAllEnvs()
  vi.resetModules()
})

describe('frontend configuration', () => {
  it('reads validated Vite API and scan polling settings', async () => {
    vi.stubEnv('VITE_API_BASE_URL', 'https://api.example.test')
    vi.stubEnv('VITE_API_TIMEOUT_MS', '15000')
    vi.stubEnv('VITE_SCAN_POLL_INTERVAL_MS', '1250')

    const config = await import('./config')

    expect(config.API_BASE_URL).toBe('https://api.example.test')
    expect(config.API_REQUEST_TIMEOUT_MS).toBe(15000)
    expect(config.SCAN_POLL_INTERVAL_MS).toBe(1250)
  })

  it('rejects an API URL that is not an origin', async () => {
    vi.stubEnv('VITE_API_BASE_URL', 'https://api.example.test/api')

    await expect(import('./config')).rejects.toThrow(
      'VITE_API_BASE_URL must be an absolute HTTP(S) origin.',
    )
  })
})
