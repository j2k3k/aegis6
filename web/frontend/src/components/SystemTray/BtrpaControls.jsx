import { useState, useEffect, useRef } from 'react'
import { IconX } from '../Icons'
import { apiFetch } from '../../hooks/useApi'

export function BtrpaControls() {
  const [available, setAvailable] = useState(false)
  const [loading, setLoading] = useState(true)
  const [irks, setIrks] = useState([])
  const [liveStatus, setLiveStatus] = useState(null)
  const [guiUrl, setGuiUrl] = useState(null)
  const [newIrk, setNewIrk] = useState('')
  const [newLabel, setNewLabel] = useState('')
  const [msg, setMsg] = useState('')
  const msgTimerRef = useRef(null)

  const showMessage = (text, duration = 3000) => {
    if (msgTimerRef.current) clearTimeout(msgTimerRef.current)
    setMsg(text)
    msgTimerRef.current = setTimeout(() => setMsg(''), duration)
  }

  useEffect(() => {
    const checkStatus = async () => {
      const data = await apiFetch('/api/btrpa/status')
      if (data) {
        setAvailable(data.available === true)
        if (data.available) {
          loadIrks()
          loadLiveStatus()
        }
      }
      setLoading(false)
    }
    checkStatus()
    return () => {
      if (msgTimerRef.current) clearTimeout(msgTimerRef.current)
    }
  }, [])

  const loadIrks = async () => {
    const data = await apiFetch('/api/irk')
    if (data) setIrks(data)
  }

  const loadLiveStatus = async () => {
    const data = await apiFetch('/api/btrpa/live/status')
    if (data) {
      setLiveStatus(data)
      if (data.running) {
        const guiData = await apiFetch('/api/btrpa/gui_url')
        setGuiUrl(guiData?.url || null)
      } else {
        setGuiUrl(null)
      }
    } else {
      setGuiUrl(null)
    }
  }

  const addIrk = async () => {
    if (!newIrk.trim()) return
    const data = await apiFetch('/api/irk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ irk: newIrk.trim(), label: newLabel.trim() }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      showMessage(`Error: ${data.error}`)
    } else if (data) {
      setNewIrk('')
      setNewLabel('')
      loadIrks()
      showMessage('IRK added')
    }
  }

  const removeIrk = async (irk) => {
    const data = await apiFetch('/api/irk', {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ irk }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      showMessage(`Error: ${data.error}`)
    } else if (data) {
      loadIrks()
      showMessage('IRK removed')
    }
  }

  const startLive = async () => {
    showMessage('Starting...', 10000)
    const data = await apiFetch('/api/btrpa/live/start', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      showMessage(`Error: ${data.error}`)
    } else if (data) {
      showMessage(data.status || 'Started')
      loadLiveStatus()
    } else {
      showMessage('Error: Failed to start')
    }
  }

  const stopLive = async () => {
    const data = await apiFetch('/api/btrpa/live/stop', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      showMessage(`Error: ${data.error}`)
    } else if (data) {
      showMessage('Stopped')
      setGuiUrl(null)
      loadLiveStatus()
    } else {
      showMessage('Error: Failed to stop')
    }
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
                    className="text-[10px] px-1 flex items-center" style={{ color: 'var(--aegis-danger)' }}>
              <IconX size={10} />
            </button>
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
