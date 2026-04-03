import { useState, useEffect, useCallback } from 'react'
import { IconMenu } from './Icons'
import { showToast } from './ActionToast'
import { apiFetch } from '../hooks/useApi'
import { overlay } from './panelStyles'

export function BaselinePanel({ onClose }) {
  const [baselines, setBaselines] = useState([])
  const [activeBaseline, setActiveBaseline] = useState(null)
  const [comparison, setComparison] = useState(null)
  const [newName, setNewName] = useState('')
  const [loading, setLoading] = useState(true)

  const fetchBaselines = useCallback(async () => {
    const data = await apiFetch('/api/baselines')
    if (data) setBaselines(data)
    setLoading(false)
  }, [])

  useEffect(() => { fetchBaselines() }, [fetchBaselines])

  const capture = async () => {
    const name = newName.trim() || `baseline-${new Date().toISOString().slice(0, 16).replace('T', '-')}`
    const data = await apiFetch('/api/baselines/capture', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      showToast(data.error, 'error')
    } else if (data) {
      showToast(`Baseline "${name}" captured`)
      setNewName('')
      fetchBaselines()
    } else {
      showToast('Capture failed', 'error')
    }
  }

  const activate = async (name) => {
    const data = await apiFetch(`/api/baselines/${encodeURIComponent(name)}/activate`, { method: 'POST' }, {
      retries: 1,
      confirm: true,
      allowHttpError: true,
    })
    if (data?.error) {
      showToast(data.error, 'error')
    } else if (data) {
      setActiveBaseline(name)
      showToast(`Baseline "${name}" activated`)
      await compare()
    } else { showToast('Activation failed', 'error') }
  }

  const deactivate = async () => {
    const data = await apiFetch('/api/baselines/deactivate', { method: 'POST' }, {
      retries: 1,
      confirm: true,
      allowHttpError: true,
    })
    if (data?.error) {
      showToast(data.error, 'error')
      return
    }
    if (!data) {
      showToast('Failed to deactivate baseline', 'error')
      return
    }
    setActiveBaseline(null)
    setComparison(null)
    showToast('Baseline deactivated')
  }

  const compare = async () => {
    const data = await apiFetch('/api/baselines/compare')
    if (data) setComparison(data)
  }

  const deleteBaseline = async (name) => {
    const data = await apiFetch(`/api/baselines/${encodeURIComponent(name)}`, { method: 'DELETE' }, {
      retries: 1,
      confirm: true,
      allowHttpError: true,
    })
    if (data?.error) {
      showToast(data.error, 'error')
    } else if (data) {
      showToast(`Baseline "${name}" deleted`, 'warning')
      if (activeBaseline === name) { setActiveBaseline(null); setComparison(null) }
      fetchBaselines()
    }
  }

  // Escape to close
  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose])

  return (
    <div style={overlay} onClick={onClose} role="dialog" aria-modal="true" aria-label="Baseline Management">
      <div className="w-full max-w-2xl max-h-[80vh] overflow-auto rounded-lg"
           style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}
           onClick={e => e.stopPropagation()}>
        {/* Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b" style={{ borderColor: 'var(--aegis-border)' }}>
          <span className="text-sm font-bold flex items-center gap-1" style={{ color: 'var(--aegis-text)' }}>
            <IconMenu size={14} />
            Baseline Management
          </span>
          <button onClick={onClose} className="px-2 py-0.5 rounded text-xs"
                  style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }} aria-label="Close">Close</button>
        </div>

        <div className="p-4 space-y-4">
          {/* Capture new */}
          <div>
            <div className="flex gap-2">
              <input type="text" value={newName} onChange={e => setNewName(e.target.value)}
                     placeholder="Baseline name (optional)"
                     className="flex-1 px-3 py-1.5 rounded border text-xs outline-none"
                     style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}
                     onKeyDown={e => { if (e.key === 'Enter') capture() }} />
              <button onClick={capture} className="px-4 py-1.5 rounded text-xs font-bold"
                      style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
                Capture Now
              </button>
            </div>
            <div className="mt-1 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
              Letters, numbers, dashes, and underscores only. Leave blank for auto-generated name.
            </div>
          </div>

          {/* Active baseline status */}
          {activeBaseline && (
            <div className="flex items-center justify-between px-3 py-2 rounded"
                 style={{ background: 'var(--aegis-success)', color: 'var(--aegis-on-color)' }}>
              <span className="text-xs font-medium">Active: {activeBaseline}</span>
              <div className="flex gap-2">
                <button onClick={compare} className="px-2 py-0.5 rounded text-[10px] font-bold"
                        style={{ background: 'rgba(255,255,255,0.2)' }}>Refresh Diff</button>
                <button onClick={deactivate} className="px-2 py-0.5 rounded text-[10px] font-bold"
                        style={{ background: 'rgba(255,255,255,0.2)' }}>Deactivate</button>
              </div>
            </div>
          )}

          {/* Comparison results */}
          {comparison && (
            <div className="rounded p-3" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
              <div className="text-xs font-bold mb-2" style={{ color: 'var(--aegis-text)' }}>Environment Diff</div>
              <div className="grid grid-cols-3 gap-3 text-center">
                <div>
                  <div className="text-xl font-bold" style={{ color: 'var(--aegis-danger)' }}>
                    {comparison.new_devices?.length || 0}
                  </div>
                  <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>New Devices</div>
                </div>
                <div>
                  <div className="text-xl font-bold" style={{ color: 'var(--aegis-warning)' }}>
                    {comparison.changed_devices?.length || 0}
                  </div>
                  <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>Changed</div>
                </div>
                <div>
                  <div className="text-xl font-bold" style={{ color: 'var(--aegis-muted)' }}>
                    {comparison.missing_devices?.length || 0}
                  </div>
                  <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>Missing</div>
                </div>
              </div>

              {/* New devices list */}
              {comparison.new_devices?.length > 0 && (
                <div className="mt-3">
                  <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-danger)' }}>New (not in baseline):</div>
                  <div className="space-y-0.5">
                    {comparison.new_devices.slice(0, 10).map((d, i) => (
                      <div key={i} className="text-[10px] font-mono" style={{ color: 'var(--aegis-text)' }}>
                        {d.bssid || d} {d.ssid ? `(${d.ssid})` : ''}
                      </div>
                    ))}
                    {comparison.new_devices.length > 10 && (
                      <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                        +{comparison.new_devices.length - 10} more
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Saved baselines list */}
          <div>
            <div className="text-xs font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>
              Saved Baselines ({baselines.length})
            </div>
            {loading ? (
              <div className="space-y-2">
                {[1, 2].map(i => <div key={i} className="skeleton" style={{ height: 32 }} />)}
              </div>
            ) : baselines.length === 0 ? (
              <div className="text-center py-6 text-xs" style={{ color: 'var(--aegis-muted)' }}>
                No baselines saved yet. Capture one to get started.
              </div>
            ) : (
              <div className="space-y-1">
                {baselines.map(b => (
                  <div key={b.name} className="flex items-center justify-between px-3 py-2 rounded"
                       style={{ background: 'var(--aegis-bg)', border: activeBaseline === b.name ? '1px solid var(--aegis-success)' : '1px solid var(--aegis-border)' }}>
                    <div>
                      <div className="text-xs font-medium" style={{ color: 'var(--aegis-text)' }}>{b.name}</div>
                      <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                        {b.device_count} devices · {new Date(b.created_at * 1000).toLocaleString()}
                      </div>
                    </div>
                    <div className="flex gap-1">
                      {activeBaseline !== b.name && (
                        <button onClick={() => activate(b.name)}
                                className="px-2 py-0.5 rounded text-[10px] font-medium"
                                style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
                          Activate
                        </button>
                      )}
                      <button onClick={() => deleteBaseline(b.name)}
                              className="px-2 py-0.5 rounded text-[10px]"
                              style={{ color: 'var(--aegis-danger)', border: '1px solid var(--aegis-border)' }}>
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
    </div>
  )
}
