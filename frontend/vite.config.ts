import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'
import { loadEnv } from 'vite'

function readApiProxyTarget(value: string | undefined): string {
  if (value === undefined || value.trim() === '') {
    return 'http://127.0.0.1:8000'
  }

  let url: URL
  try {
    url = new URL(value)
  } catch (error) {
    if (error instanceof TypeError) {
      throw new Error('API_PROXY_TARGET must be an absolute HTTP(S) origin.')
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
    throw new Error('API_PROXY_TARGET must be an absolute HTTP(S) origin.')
  }
  return url.origin
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', '')

  return {
    plugins: [react()],
    server: {
      proxy: {
        '/api': {
          target: readApiProxyTarget(env.API_PROXY_TARGET),
          changeOrigin: true,
        },
      },
    },
    test: {
      environment: 'happy-dom',
      setupFiles: './src/test/setup.ts',
      clearMocks: true,
    },
  }
})
