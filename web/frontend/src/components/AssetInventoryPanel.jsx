import { useState, useEffect, useCallback } from 'react'
import { apiFetch } from '../hooks/useApi'
import { downloadApiFile } from '../lib/apiAuth'
import { showToast } from './ActionToast'
import { overlay, modal, card, btnPrimary, btnGhost } from './panelStyles'
import { IconMonitor, IconDownload } from './Icons'

const AUTH_STATES = [
  { value: 'all', label: 'All' },
  { value: 'authorized', label: 'Authorized', color: '#22c55e' },
  { value: 'unknown', label: 'Unknown', color: 'var(--aegis-muted)' },
  { value: 'pending-review', label: 'Pending', color: '#f59e0b' },
  { value: 'watch', label: 'Watch', color: '#3b82f6' },
  { value: 'threat', label: 'Threat', color: '#ef4444' },
  { value: 'rogue', label: 'Rogue', color: '#dc2626' },
  { value: 'retired', label: 'Retired', color: '#6b7280' },
]

const AUTH_COLORS = Object.fromEntries(AUTH_STATES.filter(a => a.color).map(a => [a.value, a.color]))

export default function AssetInventoryPanel({ onClose }) {
  const [assets, setAssets] = useState([])
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [editingNotes, setEditingNotes] = useState(null)
  const [notesText, setNotesText] = useState('')

  const fetchAssets = useCallback(async () => {
    const data = await apiFetch('/api/assets/inventory', {}, { retries: 1 })
    if (data) setAssets(data)
    setLoading(false)
  }, [])

  useEffect(() => { fetchAssets(); const iv = setInterval(fetchAssets, 15000); return () => clearInterval(iv) }, [fetchAssets])

  const setAuth = useCallback(async (identityId, status) => {
    const result = await apiFetch(`/api/identities/${identityId}/authorize`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    }, { retries: 1, confirm: true })
    if (result) {
      fetchAssets()
    } else {
      showToast('Failed to update asset authorization', 'error')
    }
  }, [fetchAssets])

  const saveNotes = useCallback(async (identityId, notes) => {
    const result = await apiFetch(`/api/identities/${identityId}/notes`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ notes }),
    }, { retries: 1, confirm: true })
    if (!result) {
      showToast('Failed to save asset notes', 'error')
      return
    }
    setEditingNotes(null)
    fetchAssets()
  }, [fetchAssets])

  const exportAssets = useCallback(async () => {
    try {
      await downloadApiFile('/api/assets/export', 'aegis6_asset_inventory.csv')
    } catch {
      showToast('Failed to export asset inventory', 'error')
    }
  }, [])

  const filtered = assets.filter(a => {
    if (filter !== 'all' && a.authorization !== filter) return false
    if (search) {
      const q = search.toLowerCase()
      return a.primary_mac.toLowerCase().includes(q) ||
        a.vendor.toLowerCase().includes(q) ||
        (a.notes || '').toLowerCase().includes(q) ||
        a.tags.some(t => t.toLowerCase().includes(q))
    }
    return true
  }).sort((a, b) => b.last_seen - a.last_seen)

  // Summary counts
  const counts = {}
  for (const a of assets) { counts[a.authorization] = (counts[a.authorization] || 0) + 1 }

  return (
    <div style={overlay} onClick={e => e.target === e.currentTarget && onClose()}>
      <div style={modal(860)}>
        {/* Header */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '16px 20px', borderBottom: '1px solid var(--aegis-border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <IconMonitor size={16} />
            <span style={{ fontSize: 14, fontWeight: 700, color: 'var(--aegis-text)' }}>Asset Inventory</span>
            <span style={{ fontSize: 11, color: 'var(--aegis-muted)' }}>{assets.length} identities</span>
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            <button onClick={exportAssets} style={{ ...btnGhost, padding: '4px 10px', display: 'flex', alignItems: 'center', gap: 4 }}>
              <IconDownload size={12} /> CSV
            </button>
            <button onClick={onClose} style={{ ...btnGhost, padding: '4px 10px' }}>ESC</button>
          </div>
        </div>

        {/* Filter bar */}
        <div style={{ padding: '10px 20px', borderBottom: '1px solid var(--aegis-border)', display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          {AUTH_STATES.map(a => (
            <button key={a.value} onClick={() => setFilter(a.value)} style={{
              padding: '3px 10px', fontSize: 10, fontWeight: 600, borderRadius: 12, cursor: 'pointer',
              border: filter === a.value ? '1px solid var(--aegis-accent)' : '1px solid var(--aegis-border)',
              background: filter === a.value ? 'rgba(59,130,246,0.1)' : 'transparent',
              color: a.color || 'var(--aegis-text)',
            }}>
              {a.label} {a.value !== 'all' && counts[a.value] ? `(${counts[a.value]})` : ''}
            </button>
          ))}
          <input
            value={search} onChange={e => setSearch(e.target.value)}
            placeholder="Search MAC, vendor, notes..."
            style={{ marginLeft: 'auto', padding: '4px 10px', fontSize: 11, background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', borderRadius: 6, color: 'var(--aegis-text)', width: 180 }}
          />
        </div>

        {/* Asset list */}
        <div style={{ flex: 1, overflow: 'auto', padding: '8px 16px' }}>
          {loading && <div style={{ color: 'var(--aegis-muted)', fontSize: 12, textAlign: 'center', padding: 40 }}>Loading...</div>}
          {!loading && filtered.length === 0 && <div style={{ color: 'var(--aegis-muted)', fontSize: 12, textAlign: 'center', padding: 40 }}>No assets match filter</div>}
          {filtered.map(a => (
            <div key={a.identity_id} style={{ ...card, marginBottom: 8, padding: 12 }}>
              <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 12 }}>
                {/* Left: identity info */}
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                    <span style={{ fontFamily: 'monospace', fontSize: 12, color: 'var(--aegis-text)', fontWeight: 600 }}>{a.primary_mac}</span>
                    <AuthBadge status={a.authorization} />
                    {a.device_type !== 'UNKNOWN' && <span style={{ fontSize: 9, padding: '1px 5px', borderRadius: 4, background: 'var(--aegis-bg2)', color: 'var(--aegis-muted)' }}>{a.device_type}</span>}
                    {a.risk_score > 0 && <span style={{ fontSize: 9, padding: '1px 5px', borderRadius: 4, background: a.risk_score > 50 ? 'rgba(239,68,68,0.15)' : 'rgba(245,158,11,0.15)', color: a.risk_score > 50 ? '#ef4444' : '#f59e0b' }}>risk:{a.risk_score}</span>}
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--aegis-muted)', marginBottom: 2 }}>
                    {a.vendor} {a.known_macs.length > 1 && <span> | {a.known_macs.length} MACs</span>}
                    {' | '}{a.observation_count} obs
                    {' | '}age: {a.age_hours < 1 ? `${(a.age_hours * 60).toFixed(0)}m` : `${a.age_hours.toFixed(1)}h`}
                    {' | '}idle: {a.idle_minutes < 1 ? '<1m' : a.idle_minutes < 60 ? `${a.idle_minutes.toFixed(0)}m` : `${(a.idle_minutes / 60).toFixed(1)}h`}
                    {a.alert_count > 0 && <span style={{ color: '#ef4444' }}> | {a.alert_count} alerts</span>}
                  </div>
                  {a.tags.length > 0 && (
                    <div style={{ display: 'flex', gap: 4, marginTop: 4, flexWrap: 'wrap' }}>
                      {a.tags.map(t => <span key={t} style={{ fontSize: 9, padding: '1px 6px', borderRadius: 4, background: 'rgba(59,130,246,0.12)', color: 'var(--aegis-accent)' }}>{t}</span>)}
                    </div>
                  )}
                  {/* Notes */}
                  {editingNotes === a.identity_id ? (
                    <div style={{ marginTop: 6, display: 'flex', gap: 4 }}>
                      <input value={notesText} onChange={e => setNotesText(e.target.value)}
                        style={{ flex: 1, padding: '3px 8px', fontSize: 11, background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', borderRadius: 4, color: 'var(--aegis-text)' }}
                        placeholder="Add notes..." autoFocus onKeyDown={e => e.key === 'Enter' && saveNotes(a.identity_id, notesText)} />
                      <button onClick={() => saveNotes(a.identity_id, notesText)} style={{ ...btnPrimary, padding: '3px 8px', fontSize: 10 }}>Save</button>
                      <button onClick={() => setEditingNotes(null)} style={{ ...btnGhost, padding: '3px 8px', fontSize: 10 }}>Cancel</button>
                    </div>
                  ) : (
                    <div style={{ marginTop: 4, fontSize: 11, color: a.notes ? 'var(--aegis-text)' : 'var(--aegis-muted)', cursor: 'pointer', fontStyle: a.notes ? 'normal' : 'italic' }}
                      onClick={() => { setEditingNotes(a.identity_id); setNotesText(a.notes || '') }}>
                      {a.notes || 'Click to add notes...'}
                    </div>
                  )}
                </div>

                {/* Right: classification dropdown */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4, alignItems: 'flex-end', flexShrink: 0 }}>
                  <select value={a.authorization} onChange={e => setAuth(a.identity_id, e.target.value)}
                    style={{ padding: '4px 8px', fontSize: 10, background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', borderRadius: 4, color: AUTH_COLORS[a.authorization] || 'var(--aegis-text)', cursor: 'pointer' }}>
                    {AUTH_STATES.filter(s => s.value !== 'all').map(s => (
                      <option key={s.value} value={s.value}>{s.label}</option>
                    ))}
                  </select>
                  <span style={{ fontSize: 9, color: 'var(--aegis-muted)', fontFamily: 'monospace' }}>{a.identity_id}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

function AuthBadge({ status }) {
  const color = AUTH_COLORS[status] || 'var(--aegis-muted)'
  return (
    <span style={{ fontSize: 9, fontWeight: 700, padding: '1px 6px', borderRadius: 4, background: `${color}22`, color, textTransform: 'uppercase' }}>
      {status}
    </span>
  )
}
