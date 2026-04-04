import { useState, useEffect, useCallback } from 'react'
import { showToast } from './ActionToast'
import { apiFetch } from '../hooks/useApi'
import { overlay } from './panelStyles'

export function MissionPanel({ onClose }) {
  const [missions, setMissions] = useState([])
  const [loading, setLoading] = useState(true)
  const [saveName, setSaveName] = useState('')
  const [saveDesc, setSaveDesc] = useState('')

  const fetchMissions = useCallback(async () => {
    const data = await apiFetch('/api/missions')
    if (data) setMissions(data)
    setLoading(false)
  }, [])

  useEffect(() => { fetchMissions() }, [fetchMissions])

  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose])

  const handleSave = async () => {
    if (!saveName.trim()) return showToast('Enter a mission name', 'warning')
    const data = await apiFetch('/api/missions/save', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: saveName.trim(), description: saveDesc.trim() }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      showToast(data.error, 'error')
    } else if (data) {
      showToast('Mission saved')
      setSaveName('')
      setSaveDesc('')
      fetchMissions()
    } else { showToast('Failed to save', 'error') }
  }

  const handleActivate = async (name) => {
    const data = await apiFetch('/api/missions/activate', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) showToast(data.error, 'error')
    else if (data) showToast(`Mission "${name}" activated`)
    else showToast('Failed to activate', 'error')
  }

  const handleDelete = async (name) => {
    const data = await apiFetch('/api/missions/delete', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) showToast(data.error, 'error')
    else if (data) { showToast('Mission deleted'); fetchMissions() }
    else showToast('Failed to delete', 'error')
  }

  return (
    <div style={overlay} onClick={onClose} role="dialog" aria-modal="true" aria-label="Mission Profiles">
      <div style={{
        background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)',
        borderRadius: '8px', width: '100%', maxWidth: '500px', maxHeight: '80vh',
        overflow: 'auto',
      }} onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between px-4 py-3 border-b"
             style={{ borderColor: 'var(--aegis-border)' }}>
          <span className="font-bold text-sm" style={{ color: 'var(--aegis-text)' }}>Mission Profiles</span>
          <button onClick={onClose} autoFocus className="text-xs px-2 py-1 rounded"
                  style={{ color: 'var(--aegis-muted)', background: 'var(--aegis-bg)' }} aria-label="Close">
            Close (Esc)
          </button>
        </div>

        {/* Save current */}
        <div className="px-4 py-3 border-b" style={{ borderColor: 'var(--aegis-border)' }}>
          <div className="text-[10px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>SAVE CURRENT CONFIG</div>
          <div className="flex gap-2 mb-2">
            <input type="text"
                   aria-label="Mission name"
                   value={saveName} onChange={e => setSaveName(e.target.value)}
                   placeholder="Mission name"
                   className="flex-1 px-2 py-1.5 text-xs rounded border outline-none"
                   style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}
                   onKeyDown={e => { if (e.key === 'Enter') handleSave() }} />
            <button onClick={handleSave} className="px-3 py-1.5 rounded text-xs font-medium"
                    style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
              Save
            </button>
          </div>
          <input type="text"
                 aria-label="Mission description"
                 value={saveDesc} onChange={e => setSaveDesc(e.target.value)}
                 placeholder="Description (optional)"
                 className="w-full px-2 py-1.5 text-xs rounded border outline-none"
                 style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
        </div>

        {/* List */}
        <div className="px-4 py-3">
          <div className="text-[10px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>SAVED MISSIONS</div>
          {loading ? (
            <div className="space-y-2">
              {[1, 2].map(i => <div key={i} className="skeleton" style={{ height: 40 }} />)}
            </div>
          ) : missions.length === 0 ? (
            <div className="text-xs py-4 text-center" style={{ color: 'var(--aegis-muted)' }}>
              No saved missions yet
            </div>
          ) : (
            <div className="space-y-2">
              {missions.map(m => (
                <div key={m.name} className="flex items-center justify-between px-3 py-2 rounded"
                     style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                  <div>
                    <div className="text-xs font-medium" style={{ color: 'var(--aegis-text)' }}>{m.name}</div>
                    {m.description && (
                      <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>{m.description}</div>
                    )}
                  </div>
                  <div className="flex gap-1.5 shrink-0">
                    <button onClick={() => handleActivate(m.name)}
                            className="px-2 py-1 rounded text-[10px] font-medium"
                            style={{ background: 'var(--aegis-success)', color: 'var(--aegis-on-color)' }}>
                      Activate
                    </button>
                    <button onClick={() => handleDelete(m.name)}
                            className="px-2 py-1 rounded text-[10px] font-medium"
                            style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-danger)', border: '1px solid var(--aegis-border)' }}>
                      Delete
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
