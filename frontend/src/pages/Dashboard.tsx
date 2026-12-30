import { useEffect, useRef, useState } from 'react'
import { Activity, Check, CircleHelp, RefreshCw } from 'lucide-react'

import { getHealth, isAbortError } from '../services/api'

type ConnectionState =
  | { status: 'checking' }
  | { status: 'online' }
  | { status: 'offline'; message: string }

export function Dashboard() {
  const healthRequest = useRef<AbortController | null>(null)
  const [connection, setConnection] = useState<ConnectionState>({
    status: 'checking',
  })

  async function checkConnection() {
    healthRequest.current?.abort()
    const controller = new AbortController()
    healthRequest.current = controller
    setConnection({ status: 'checking' })

    try {
      await getHealth(controller.signal)
      if (!controller.signal.aborted) {
        setConnection({ status: 'online' })
      }
    } catch (error) {
      if (controller.signal.aborted || isAbortError(error)) {
        return
      }
      setConnection({
        status: 'offline',
        message:
          error instanceof Error ? error.message : 'Unable to reach the API',
      })
    } finally {
      if (healthRequest.current === controller) {
        healthRequest.current = null
      }
    }
  }

  useEffect(() => {
    void checkConnection()
    return () => healthRequest.current?.abort()
  }, [])

  return (
    <div className="space-y-8">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="mb-2 text-xs font-semibold uppercase tracking-[0.18em] text-accent">
            Workspace
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Dashboard
          </h1>
          <p className="mt-2 text-sm text-muted">
            Your local network engineering workspace.
          </p>
        </div>
        <span className="rounded-md border border-line bg-panel px-3 py-2 text-xs text-muted">
          Phase 1 · Desktop core
        </span>
      </header>

      <section aria-labelledby="system-status" className="max-w-xl">
        <div className="mb-3 flex items-center gap-2">
          <Activity size={16} className="text-accent" />
          <h2
            id="system-status"
            className="text-sm font-medium text-slate-200"
          >
            System status
          </h2>
        </div>
        <div className="rounded-lg border border-line bg-panel p-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <span
                className={`flex h-9 w-9 items-center justify-center rounded-md ${
                  connection.status === 'online'
                    ? 'bg-accent/10 text-accent'
                    : connection.status === 'offline'
                      ? 'bg-rose-400/10 text-rose-300'
                      : 'bg-slate-400/10 text-slate-300'
                }`}
              >
                {connection.status === 'online' ? (
                  <Check size={18} />
                ) : (
                  <Activity size={18} />
                )}
              </span>
              <div>
                <p className="text-sm font-medium text-slate-100">
                  Backend API
                </p>
                <p aria-live="polite" className="mt-1 text-xs text-muted">
                  {connection.status === 'checking' && 'Checking connection…'}
                  {connection.status === 'online' && 'Connected · API is healthy'}
                  {connection.status === 'offline' &&
                    `Unavailable · ${connection.message}`}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void checkConnection()}
              disabled={connection.status === 'checking'}
              className="inline-flex items-center gap-2 rounded-md border border-line px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-slate-500 hover:text-white disabled:cursor-wait disabled:opacity-50"
            >
              <RefreshCw
                size={14}
                className={connection.status === 'checking' ? 'animate-spin' : ''}
              />
              Check connection
            </button>
          </div>
        </div>
      </section>

      <section aria-labelledby="getting-started" className="max-w-xl">
        <div className="mb-3 flex items-center gap-2">
          <CircleHelp size={16} className="text-muted" />
          <h2
            id="getting-started"
            className="text-sm font-medium text-slate-200"
          >
            Getting started
          </h2>
        </div>
        <div className="rounded-lg border border-line bg-panel p-5">
          <p className="text-sm leading-6 text-slate-300">
            The application foundation is ready. Network discovery and
            diagnostics will appear here as they are implemented. No network
            measurements are shown until a real data source is connected.
          </p>
        </div>
      </section>
    </div>
  )
}
