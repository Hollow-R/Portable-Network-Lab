import { afterEach, describe, expect, it, vi } from 'vitest'

import {
  ApiHttpError,
  ApiNetworkError,
  ApiResponseError,
  ApiTimeoutError,
  getHealth,
} from './api'

afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('API client', () => {
  it('returns a validated health response', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ status: 'ok' }), { status: 200 }),
      ),
    )

    await expect(getHealth()).resolves.toEqual({ status: 'ok' })
  })

  it('preserves structured HTTP errors and their status', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({ detail: 'Interface enumeration unavailable.' }),
          { status: 503 },
        ),
      ),
    )

    await expect(getHealth()).rejects.toMatchObject({
      name: ApiHttpError.name,
      message: 'Interface enumeration unavailable.',
      status: 503,
    })
  })

  it('distinguishes network failures from HTTP failures', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('offline')))

    await expect(getHealth()).rejects.toBeInstanceOf(ApiNetworkError)
  })

  it('reports request timeouts distinctly', async () => {
    vi.useFakeTimers()
    vi.stubGlobal(
      'fetch',
      vi.fn(
        (_input: RequestInfo | URL, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              reject(new DOMException('Aborted', 'AbortError'))
            })
          }),
      ),
    )

    const request = getHealth()
    const rejected = expect(request).rejects.toBeInstanceOf(ApiTimeoutError)
    await vi.advanceTimersByTimeAsync(10_000)

    await rejected
  })

  it('rejects malformed JSON and unexpected response shapes', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: () => Promise.reject(new SyntaxError('bad JSON')),
        })
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ status: 'degraded' }), { status: 200 }),
        ),
    )

    await expect(getHealth()).rejects.toBeInstanceOf(ApiResponseError)
    await expect(getHealth()).rejects.toBeInstanceOf(ApiResponseError)
  })
})
