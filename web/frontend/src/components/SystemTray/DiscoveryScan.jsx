import { useState, useEffect } from 'react'

const BANDS = ['all', '2ghz', '5ghz', '6ghz']

export function DiscoveryScan() {
  const [band, setBand] = useState('all')
  const [status, setStatus] = useState(null)
  const [msg, setMsg] = useState('')

  useEffect(() => {
    loadStatus()
    const interval = setInterval(loadStatus, 5000)
    return () => clearInterval(interval)
  }, [])

  const loadStatus = async () => {
    try {
      const res = await fetch('/api/scan/discovery/status')
      setStatus(await res.json())
    } catch (err) {
      console.warn('[DiscoveryScan] status load error: ' + err.message)
    }
  }

  const triggerScan = async () => {
    setMsg('Scan queued...')
    try {
      await fetch('/api/scan/discovery', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ band }),
      })
      setMsg(`${band} scan queued`)
    } catch (e) {
      setMsg('Error: ' + e.message)
    }
    setTimeout(() => setMsg(''), 3000)
  }

  return (
    <div className="p-3 text-xs space-y-3">
      {msg && <div className="px-2 py-1 rounded text-[10px]" style={{ background: 'var(--aegis-accent)', color: '#fff' }}>{msg}</div>}

      {/* Status */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>Scan Status</div>
        {status ? (
          <div className="space-y-0.5">
            <div>Last scan: <span className="font-medium">
              {status.seconds_ago != null ? `${Math.round(status.seconds_ago)}s ago` : 'Never'}
            </span></div>
            <div>Interval: {status.interval}s</div>
            <div>Pending: {status.pending ? 'Yes' : 'No'}</div>
          </div>
        ) : <span style={{ color: 'var(--aegis-muted)' }}>Loading...</span>}
      </div>

      {/* Band selector */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>Band</div>
        <div className="flex gap-1">
          {BANDS.map(b => (
            <button key={b} onClick={() => setBand(b)}
                    className="px-2 py-0.5 rounded border text-[10px] font-medium uppercase"
                    style={{
                      background: band === b ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                      borderColor: band === b ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                      color: band === b ? '#fff' : 'var(--aegis-muted)',
                    }}>
              {b}
            </button>
          ))}
        </div>
      </div>

      <button onClick={triggerScan}
              className="px-3 py-1 rounded font-medium"
              style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
        Trigger Discovery Scan
      </button>
    </div>
  )
}
