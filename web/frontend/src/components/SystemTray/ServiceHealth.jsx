import { useSystemStore } from '../../stores/systemStore'

const STATUS_COLORS = {
  running: 'var(--aegis-success)',
  ok: 'var(--aegis-success)',
  degraded: 'var(--aegis-warning)',
  down: 'var(--aegis-danger)',
  crashed: 'var(--aegis-danger)',
  error: 'var(--aegis-danger)',
  unavailable: 'var(--aegis-muted)',
}

export function ServiceHealth() {
  const services = useSystemStore(s => s.services)
  const entries = Object.entries(services)

  if (entries.length === 0) {
    return (
      <div className="p-4 text-xs text-center" style={{ color: 'var(--aegis-muted)' }}>
        No service data — waiting for SSE...
      </div>
    )
  }

  return (
    <div className="p-3">
      <div className="grid grid-cols-3 gap-2">
        {entries.map(([name, info]) => {
          const status = typeof info === 'string' ? info : (info?.status || 'unavailable')
          const reason = typeof info === 'object' ? info?.reason : null
          const color = STATUS_COLORS[status.toLowerCase()] || 'var(--aegis-muted)'

          return (
            <div key={name} className="rounded p-2 border"
                 style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)' }}>
              <div className="flex items-center gap-1.5 mb-1">
                <span className="w-2 h-2 rounded-full shrink-0" style={{ background: color }} />
                <span className="text-xs font-medium truncate">{name}</span>
              </div>
              <div className="text-[10px] capitalize" style={{ color }}>{status}</div>
              {reason && <div className="text-[9px] mt-0.5 truncate" style={{ color: 'var(--aegis-muted)' }}>{reason}</div>}
            </div>
          )
        })}
      </div>
    </div>
  )
}
