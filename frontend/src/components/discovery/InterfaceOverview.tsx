import { Network } from 'lucide-react'

interface InterfaceStat {
  label: string
  value: number
}

interface InterfaceOverviewProps {
  stats: InterfaceStat[]
  loaded: boolean
  unknownActive: number
}

export function InterfaceOverview({
  stats,
  loaded,
  unknownActive,
}: InterfaceOverviewProps) {
  return (
    <section aria-labelledby="interface-overview">
      <div className="mb-3 flex items-center gap-2">
        <Network size={16} className="text-accent" />
        <h2
          id="interface-overview"
          className="text-sm font-medium text-slate-200"
        >
          Interface overview
        </h2>
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-4">
        {stats.map(({ label, value }) => (
          <div key={label} className="rounded-lg border border-line bg-panel p-4">
            <p className="text-xs text-muted">{label}</p>
            <p className="mt-2 text-2xl font-semibold tabular-nums text-white">
              {loaded ? value : '—'}
            </p>
          </div>
        ))}
      </div>
      {loaded && unknownActive > 0 && (
        <p className="mt-3 text-xs text-muted">
          {unknownActive} active{' '}
          {unknownActive === 1 ? 'interface has' : 'interfaces have'} an unknown
          classification. They are counted in Active connections, but not as
          physical or virtual.
        </p>
      )}
    </section>
  )
}
