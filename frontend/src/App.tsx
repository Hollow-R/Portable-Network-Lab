import { useState } from 'react'
import {
  Activity,
  BarChart3,
  Gauge,
  LayoutDashboard,
  Network,
  Radio,
  Settings,
  Shield,
  Waypoints,
  type LucideIcon,
} from 'lucide-react'

import { Dashboard } from './pages/Dashboard'
import { NetworkDiscovery } from './pages/NetworkDiscovery'
import { ScanSessionProvider } from './contexts/ScanSessionContext'

type PageId =
  | 'dashboard'
  | 'wireless'
  | 'discovery'
  | 'diagnostics'
  | 'security'
  | 'analytics'
  | 'settings'

interface NavigationItem {
  id: PageId
  label: string
  icon: LucideIcon
}

const navigationItems: NavigationItem[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'wireless', label: 'Wireless Intelligence', icon: Radio },
  { id: 'discovery', label: 'Network Discovery', icon: Network },
  { id: 'diagnostics', label: 'Diagnostics', icon: Gauge },
  { id: 'security', label: 'Security Lab', icon: Shield },
  { id: 'analytics', label: 'Analytics', icon: BarChart3 },
  { id: 'settings', label: 'Settings', icon: Settings },
]

const pageLabels = new Map(navigationItems.map(({ id, label }) => [id, label]))

export default function App() {
  return (
    <ScanSessionProvider>
      <ApplicationShell />
    </ScanSessionProvider>
  )
}

function ApplicationShell() {
  const [activePage, setActivePage] = useState<PageId>('dashboard')

  return (
    <div className="min-h-screen bg-canvas text-slate-200 md:flex">
      <aside className="border-b border-line bg-[#0e1219] md:flex md:min-h-screen md:w-64 md:shrink-0 md:flex-col md:border-b-0 md:border-r">
        <div className="flex h-16 items-center gap-3 border-b border-line px-5">
          <div className="flex h-8 w-8 items-center justify-center rounded-md bg-accent/10 text-accent">
            <Waypoints size={18} />
          </div>
          <div>
            <p className="text-sm font-semibold tracking-wide text-white">
              Portable Network Lab
            </p>
            <p className="mt-0.5 text-[10px] uppercase tracking-[0.16em] text-muted">
              Desktop workspace
            </p>
          </div>
        </div>

        <nav aria-label="Main navigation" className="p-3 md:flex-1 md:py-5">
          <p className="mb-2 hidden px-3 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500 md:block">
            Workspace
          </p>
          <div className="flex gap-1 overflow-x-auto md:flex-col">
            {navigationItems.map(({ id, label, icon: Icon }) => {
              const isActive = activePage === id

              return (
                <button
                  key={id}
                  type="button"
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => setActivePage(id)}
                  className={`flex shrink-0 items-center gap-3 rounded-md px-3 py-2.5 text-left text-xs font-medium transition md:w-full ${
                    isActive
                      ? 'bg-accent/10 text-accent'
                      : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'
                  }`}
                >
                  <Icon size={16} strokeWidth={1.8} />
                  {label}
                </button>
              )
            })}
          </div>
        </nav>

        <div className="hidden border-t border-line p-4 md:block">
          <div className="flex items-center gap-2 text-[11px] text-slate-500">
            <span className="h-1.5 w-1.5 rounded-full bg-accent" />
            Local desktop environment
          </div>
        </div>
      </aside>

      <main className="min-w-0 flex-1">
        <div className="mx-auto max-w-6xl px-5 py-8 md:px-9 md:py-10">
          {activePage === 'dashboard' ? (
            <Dashboard />
          ) : activePage === 'discovery' ? (
            <NetworkDiscovery />
          ) : (
            <section className="max-w-xl">
              <p className="mb-2 text-xs font-semibold uppercase tracking-[0.18em] text-accent">
                Module
              </p>
              <h1 className="text-2xl font-semibold tracking-tight text-white">
                {pageLabels.get(activePage)}
              </h1>
              <div className="mt-6 rounded-lg border border-line bg-panel p-5">
                <div className="flex items-start gap-3">
                  <Activity
                    size={18}
                    className="mt-0.5 shrink-0 text-muted"
                  />
                  <div>
                    <p className="text-sm font-medium text-slate-200">
                      Not implemented yet
                    </p>
                    <p className="mt-2 text-sm leading-6 text-muted">
                      This module is planned for a future development
                      increment. It does not perform scans or display
                      demonstration data.
                    </p>
                  </div>
                </div>
              </div>
            </section>
          )}
        </div>
      </main>
    </div>
  )
}
