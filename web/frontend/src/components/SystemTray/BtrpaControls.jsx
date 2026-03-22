import { useState, useEffect } from 'react'

export function BtrpaControls() {
  const [available, setAvailable] = useState(false)
  const [loading, setLoading] = useState(true)
  const [irks, setIrks] = useState([])
  const [liveStatus, setLiveStatus] = useState(null)
  const [guiUrl, setGuiUrl] = useState(null)
  const [newIrk, setNewIrk] = useState('')
  const [newLabel, setNewLabel] = useState('')
  const [msg, setMsg] = useState('')

  useEffect(() => {
    const checkStatus = async () => {
      try {
        const res = await fetch('/api/btrpa/status')
        const data = await res.json()
        setAvailable(data.available === true)
        if (data.available) {
          loadIrks()
          loadLiveStatus()
        }
      } catch (err) {
        console.warn('[BtrpaControls] check status failed:', err.message)
      }
      setLoading(false)
    }
    checkStatus()
  }, [])

  const loadIrks = async () => {
    try {
      const res = await fetch('/api/irk')
      setIrks(await res.json())
    } catch (err) {
      console.warn('[BtrpaControls] load IRKs failed:', err.message)
    }
  }

  const loadLiveStatus = async () => {
    try {
      const res = await fetch('/api/btrpa/live/status')
      const data = await res.json()
      setLiveStatus(data)
      if (data.running) {
        try {
          const guiRes = await fetch('/api/btrpa/gui_url')
          const guiData = await guiRes.json()
          setGuiUrl(guiData.url)
        } catch (err) {
          console.warn('[BtrpaControls] fetch GUI URL failed:', err.message)
        }
      }
    } catch (err) {
      console.warn('[BtrpaControls] load live status failed:', err.message)
    }
  }

  const addIrk = async () => {
    if (!newIrk.trim()) return
    try {
      await fetch('/api/irk', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ irk: newIrk.trim(), label: newLabel.trim() }),
      })
      setNewIrk('')
      setNewLabel('')
      loadIrks()
    } catch (err) {
      console.error('[BtrpaControls] add IRK failed:', err.message)
    }
  }

  const removeIrk = async (irk) => {
    try {
      await fetch('/api/irk', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ irk }),
      })
      loadIrks()
    } catch (err) {
      console.error('[BtrpaControls] remove IRK failed:', err.message)
    }
  }

  const startLive = async () => {
    setMsg('Starting...')
    try {
      const res = await fetch('/api/btrpa/live/start', { method: 'POST' })
      const data = await res.json()
      setMsg(data.status || 'Started')
      loadLiveStatus()
    } catch (err) {
      console.error('[BtrpaControls] start live failed:', err.message)
      setMsg('Error: ' + err.message)
    }
    setTimeout(() => setMsg(''), 3000)
  }

  const stopLive = async () => {
    try {
      await fetch('/api/btrpa/live/stop', { method: 'POST' })
      setMsg('Stopped')
      setGuiUrl(null)
      loadLiveStatus()
    } catch (err) {
      console.error('[BtrpaControls] stop live failed:', err.message)
      setMsg('Error: ' + err.message)
    }
    setTimeout(() => setMsg(''), 3000)
  }

  if (loading) return <div className="p-4 text-xs text-center" style={{ color: 'var(--aegis-muted)' }}>Checking btrpa...</div>
  if (!available) return <div className="p-4 text-xs text-center" style={{ color: 'var(--aegis-muted)' }}>btrpa-scan not available</div>

  return (
    <div className="p-3 text-xs space-y-3">
      {msg && <div className="px-2 py-1 rounded text-[10px]" style={{ background: 'var(--aegis-accent)', color: '#fff' }}>{msg}</div>}

      {/* IRK Management */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>IRK Keys</div>
        {Array.isArray(irks) && irks.length > 0 ? irks.map((irk, i) => (
          <div key={i} className="flex items-center justify-between py-0.5" style={{ borderBottom: '1px solid var(--aegis-border)' }}>
            <div>
              <span className="font-mono text-[10px]">{(irk.irk || irk).substring(0, 16)}...</span>
              {irk.label && <span className="ml-1" style={{ color: 'var(--aegis-muted)' }}>{irk.label}</span>}
            </div>
            <button onClick={() => removeIrk(irk.irk || irk)}
                    className="text-[10px] px-1" style={{ color: 'var(--aegis-danger)' }}>✕</button>
          </div>
        )) : <span style={{ color: 'var(--aegis-muted)' }}>No IRKs configured</span>}
        <div className="flex gap-1 mt-1">
          <input value={newIrk} onChange={e => setNewIrk(e.target.value)} placeholder="IRK hex (32 chars)"
                 className="flex-1 px-2 py-0.5 rounded border text-[10px] outline-none"
                 style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
          <input value={newLabel} onChange={e => setNewLabel(e.target.value)} placeholder="Label"
                 className="w-20 px-2 py-0.5 rounded border text-[10px] outline-none"
                 style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
          <button onClick={addIrk} className="px-2 py-0.5 rounded text-[10px] font-medium"
                  style={{ background: 'var(--aegis-accent)', color: '#fff' }}>Add</button>
        </div>
      </div>

      {/* Live Scanner */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>Live Scanner</div>
        <div className="flex gap-2">
          <button onClick={startLive} className="px-2 py-0.5 rounded border text-[10px] font-medium"
                  style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-success)' }}>
            Start
          </button>
          <button onClick={stopLive} className="px-2 py-0.5 rounded border text-[10px] font-medium"
                  style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-danger)' }}>
            Stop
          </button>
          {liveStatus?.running && <span className="text-[10px] py-0.5" style={{ color: 'var(--aegis-success)' }}>● Running</span>}
        </div>
      </div>

      {/* Radar iframe */}
      {guiUrl && (
        <div>
          <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>Radar View</div>
          <iframe src={guiUrl} className="w-full rounded border" style={{ height: '120px', borderColor: 'var(--aegis-border)' }} title="btrpa radar" />
        </div>
      )}
    </div>
  )
}
