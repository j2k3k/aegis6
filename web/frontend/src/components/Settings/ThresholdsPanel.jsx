import { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import { apiFetch } from '../../hooks/useApi'
import { ThresholdRow, Badge } from './ThresholdRow'

/**
 * ThresholdsPanel — view and manage adaptive detection thresholds.
 *
 * Shows all registered thresholds grouped by category, with:
 * - Provenance badges (user | environment | environment+baseline | default)
 * - Inline editing for user overrides
 * - Reset to computed value
 * - Environment preview (see what thresholds would be under a different env)
 * - Category filtering
 */

const CATEGORY_META = {
  attack:     { label: 'Attack',     color: 'var(--aegis-danger)' },
  traffic:    { label: 'Traffic',    color: 'var(--aegis-warning)' },
  behavioral: { label: 'Behavioral', color: 'var(--aegis-accent)' },
  timing:     { label: 'Timing',     color: 'var(--aegis-muted)' },
  structural: { label: 'Structural', color: 'var(--aegis-text)' },
  policy:     { label: 'Policy',     color: 'var(--aegis-text)' },
}

const ENVIRONMENTS = [
  { key: 'secure_facility', label: 'Secure Facility' },
  { key: 'corporate',       label: 'Corporate' },
  { key: 'conference',      label: 'Conference' },
  { key: 'field_ops',       label: 'Field Ops' },
  { key: 'home_lab',        label: 'Home Lab' },
]

export function ThresholdsPanel() {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [previewEnv, setPreviewEnv] = useState(null)
  const [preview, setPreview] = useState(null)
  const [msg, setMsg] = useState('')
  const msgTimerRef = useRef(null)

  const flash = (text, duration = 3000) => {
    if (msgTimerRef.current) clearTimeout(msgTimerRef.current)
    setMsg(text)
    msgTimerRef.current = setTimeout(() => setMsg(''), duration)
  }

  const fetchThresholds = useCallback(async () => {
    const d = await apiFetch('/api/thresholds')
    if (d) {
      setData(d)
    }
    setLoading(false)
  }, [])

  useEffect(() => {
    fetchThresholds()
    return () => {
      if (msgTimerRef.current) clearTimeout(msgTimerRef.current)
    }
  }, [fetchThresholds])

  // Preview fetch
  useEffect(() => {
    if (!previewEnv || (data && previewEnv === data.environment)) {
      setPreview(null)
      return
    }
    let cancelled = false
    apiFetch(`/api/thresholds/preview?env=${previewEnv}`).then(d => {
      if (!cancelled && d) setPreview(d)
    }).catch(() => {
      // Ignore preview errors — optional feature
    })
    return () => { cancelled = true }
  }, [previewEnv, data?.environment])

  const handleOverride = async (key, value) => {
    const d = await apiFetch(`/api/thresholds/${key}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ value }),
    }, { confirm: true, allowHttpError: true })
    if (d) {
      if (d.error) {
        flash(d.error)
        return
      }
      flash(`${key} → ${value} (user override)`)
      fetchThresholds()
    }
  }

  const handleReset = async (key) => {
    const d = await apiFetch(`/api/thresholds/${key}/reset`, { method: 'DELETE' }, { confirm: true, allowHttpError: true })
    if (d) {
      if (d.error) {
        flash(d.error)
        return
      }
      flash(`${key} reset to ${d.value}`)
      fetchThresholds()
    }
  }

  // Group + filter thresholds
  const groups = useMemo(() => {
    if (!data?.thresholds) return {}
    const searchLower = search.toLowerCase()
    const filtered = data.thresholds.filter(t => {
      if (filter !== 'all' && t.category !== filter) return false
      if (search && !t.key.toLowerCase().includes(searchLower)) return false
      return true
    })
    const g = {}
    for (const t of filtered) {
      const cat = t.category || 'other'
      if (!g[cat]) g[cat] = []
      g[cat].push(t)
    }
    return g
  }, [data, filter, search])

  // Build preview lookup for comparison
  const previewLookup = useMemo(() => {
    if (!preview?.thresholds) return null
    const m = {}
    for (const [key, info] of Object.entries(preview.thresholds)) {
      m[key] = info.value
    }
    return m
  }, [preview])

  const categories = ['all', 'attack', 'traffic', 'behavioral', 'timing', 'structural', 'policy']
  const changedCount = data?.thresholds?.filter(t => t.effective !== t.default).length || 0

  if (loading) {
    return <div className="p-3 text-xs" style={{ color: 'var(--aegis-muted)' }}>Loading thresholds...</div>
  }

  return (
    <div className="p-3 text-xs" style={{ display: 'flex', flexDirection: 'column', gap: 8, height: '100%' }}>
      {msg && <div style={{ padding: '4px 8px', borderRadius: 4, fontSize: 10, background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>{msg}</div>}

      {/* Header row: env info + stats */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
        <div style={{ fontSize: 10, color: 'var(--aegis-muted)' }}>
          Environment: <strong style={{ color: 'var(--aegis-text)' }}>{data?.environment?.replace(/_/g, ' ')}</strong>
          {data?.baseline_active && <span style={{ marginLeft: 6, color: 'var(--aegis-success)' }}>● baseline active</span>}
        </div>
        <div style={{ flex: 1 }} />
        <div style={{ fontSize: 9, color: 'var(--aegis-muted)' }}>
          {changedCount} adjusted · {data?.thresholds?.length || 0} total
        </div>
      </div>

      {/* Environment preview selector */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
        <span style={{ fontSize: 9, color: 'var(--aegis-muted)', flexShrink: 0 }}>Preview:</span>
        {ENVIRONMENTS.map(e => (
          <button key={e.key} onClick={() => setPreviewEnv(previewEnv === e.key ? null : e.key)}
                  style={{
                    fontSize: 9, padding: '2px 6px', borderRadius: 4, cursor: 'pointer',
                    border: '1px solid',
                    borderColor: previewEnv === e.key ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                    background: previewEnv === e.key ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                    color: previewEnv === e.key ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  }}>
            {e.label}
          </button>
        ))}
      </div>

      {/* Category filter + search */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        {categories.map(c => {
          const meta = c === 'all' ? { label: 'All', color: 'var(--aegis-text)' } : CATEGORY_META[c]
          return (
            <button key={c} onClick={() => setFilter(c)}
                    style={{
                      fontSize: 9, padding: '2px 6px', borderRadius: 4, cursor: 'pointer',
                      border: '1px solid',
                      borderColor: filter === c ? meta.color : 'var(--aegis-border)',
                      background: filter === c ? meta.color : 'var(--aegis-bg)',
                      color: filter === c ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                    }}>
              {meta.label}
            </button>
          )
        })}
        <div style={{ flex: 1 }} />
        <input aria-label="Filter thresholds"
               value={search} onChange={e => setSearch(e.target.value)}
               placeholder="Filter..."
               style={{
                 width: 120, padding: '2px 6px', fontSize: 10,
                 background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)',
                 borderRadius: 4, color: 'var(--aegis-text)', outline: 'none',
               }} />
      </div>

      {/* Threshold table */}
      <div style={{ flex: 1, overflow: 'auto', border: '1px solid var(--aegis-border)', borderRadius: 6, background: 'var(--aegis-bg)' }}>
        {/* Column headers */}
        <div style={{
          display: 'flex', alignItems: 'center', gap: 6,
          padding: '4px 8px', borderBottom: '1px solid var(--aegis-border)',
          background: 'var(--aegis-bg2)', position: 'sticky', top: 0, zIndex: 1,
        }}>
          <div style={{ flex: 1, fontSize: 9, fontWeight: 700, color: 'var(--aegis-muted)', textTransform: 'uppercase' }}>Threshold</div>
          <div style={{ width: 80, textAlign: 'right', fontSize: 9, fontWeight: 700, color: 'var(--aegis-muted)', textTransform: 'uppercase' }}>
            {previewLookup ? 'Preview' : 'Value'}
          </div>
          <div style={{ width: 50, textAlign: 'right', fontSize: 9, fontWeight: 700, color: 'var(--aegis-muted)', textTransform: 'uppercase' }}>Default</div>
          <div style={{ width: 60, textAlign: 'center', fontSize: 9, fontWeight: 700, color: 'var(--aegis-muted)', textTransform: 'uppercase' }}>Source</div>
          <div style={{ width: 20 }} />
        </div>

        {Object.keys(CATEGORY_META).map(cat => {
          const items = groups[cat]
          if (!items?.length) return null
          const meta = CATEGORY_META[cat]
          return (
            <div key={cat}>
              {/* Category header */}
              <div style={{
                padding: '4px 8px', fontSize: 9, fontWeight: 700,
                color: meta.color, textTransform: 'uppercase', letterSpacing: '0.5px',
                borderBottom: '1px solid var(--aegis-border)',
                background: 'var(--aegis-bg2)',
              }}>
                {meta.label} ({items.length})
              </div>

              {items.map(t => {
                // In preview mode, show preview values instead of current
                const displayT = previewLookup
                  ? { ...t, effective: previewLookup[t.key] ?? t.effective, source: previewLookup[t.key] !== undefined && previewLookup[t.key] !== t.default ? 'environment' : 'default' }
                  : t
                return (
                  <ThresholdRow key={t.key} t={displayT}
                                onOverride={handleOverride}
                                onReset={handleReset} />
                )
              })}
            </div>
          )
        })}

        {Object.keys(groups).length === 0 && (
          <div style={{ padding: 16, textAlign: 'center', color: 'var(--aegis-muted)', fontSize: 10 }}>
            No thresholds match filter
          </div>
        )}
      </div>
    </div>
  )
}
