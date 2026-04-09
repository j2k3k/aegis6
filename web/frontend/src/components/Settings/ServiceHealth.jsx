import { useState, useCallback } from 'react'
import { useSystemStore } from '../../stores/systemStore'

const STATUS_COLORS = {
  running: 'var(--aegis-success)',
  ok: 'var(--aegis-success)',
  degraded: 'var(--aegis-warning)',
  down: 'var(--aegis-danger)',
  crashed: 'var(--aegis-danger)',
  error: 'var(--aegis-danger)',
  unavailable: 'var(--aegis-muted)',
  waiting: 'var(--aegis-info)',
}

function InstallButton({ name, hint }) {
  const [installing, setInstalling] = useState(false)
  const [result, setResult] = useState(null)

  const handleInstall = useCallback(async () => {
    setInstalling(true)
    setResult(null)
    try {
      const res = await fetch('/api/system/install', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ service: name, command: hint }),
      })
      const data = await res.json()
      if (res.ok) {
        setResult({ ok: true, msg: data.message || 'Installed — restart to activate' })
      } else {
        setResult({ ok: false, msg: data.error || 'Install failed' })
      }
    } catch {
      setResult({ ok: false, msg: 'Network error' })
    } finally {
      setInstalling(false)
    }
  }, [name, hint])

  return (
    <div className="mt-1.5">
      <button
        onClick={handleInstall}
        disabled={installing}
        className="text-[10px] px-2 py-1 rounded font-medium"
        style={{
          background: installing ? 'var(--aegis-bg3)' : 'var(--aegis-accent-bg)',
          color: 'var(--aegis-on-color)',
          border: 'none',
          cursor: installing ? 'wait' : 'pointer',
          opacity: installing ? 0.7 : 1,
        }}
      >
        {installing ? 'Installing...' : 'Install'}
      </button>
      {result && (
        <div className="text-[9px] mt-1" style={{ color: result.ok ? 'var(--aegis-success)' : 'var(--aegis-danger)' }}>
          {result.msg}
        </div>
      )}
    </div>
  )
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
          const installHint = typeof info === 'object' ? info?.install_hint : null
          const installUrl = typeof info === 'object' ? info?.install_url : null
          const color = STATUS_COLORS[status.toLowerCase()] || 'var(--aegis-muted)'
          const isUnavailable = status.toLowerCase() === 'unavailable'

          return (
            <div key={name} className="rounded p-2 border"
                 style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)' }}>
              <div className="flex items-center gap-1.5 mb-1">
                <span className="w-2 h-2 rounded-full shrink-0" style={{ background: color }} />
                <span className="text-xs font-medium truncate">{name}</span>
              </div>
              <div className="text-[10px] capitalize" style={{ color }}>{status}</div>
              {reason && (
                <div className="text-[9px] mt-0.5" style={{ color: 'var(--aegis-muted)' }}>
                  {reason}
                </div>
              )}
              {isUnavailable && installUrl && (
                <a href={installUrl} target="_blank" rel="noopener noreferrer"
                   className="text-[9px] mt-0.5 block truncate"
                   style={{ color: 'var(--aegis-accent-text)' }}>
                  GitHub →
                </a>
              )}
              {isUnavailable && installHint && (
                <InstallButton name={name} hint={installHint} />
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}
