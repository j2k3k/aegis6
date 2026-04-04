import { useState, useEffect, useRef } from 'react'
import { apiFetch } from '../../hooks/useApi'
import { SEVERITY_COLORS as SEV_COLORS } from '../../utils/threatConstants'

export function RulesEngine() {
  const [rules, setRules] = useState([])
  const [categoryFilter, setCategoryFilter] = useState('all')
  const [expandedRule, setExpandedRule] = useState(null)
  const [msg, setMsg] = useState('')
  const msgTimerRef = useRef(null)

  const showMessage = (text, duration = 2000) => {
    if (msgTimerRef.current) clearTimeout(msgTimerRef.current)
    setMsg(text)
    msgTimerRef.current = setTimeout(() => setMsg(''), duration)
  }

  const loadRules = async () => {
    const data = await apiFetch('/api/rules')
    if (data) setRules(Array.isArray(data) ? data : data.rules || [])
  }

  useEffect(() => {
    loadRules()
    return () => {
      if (msgTimerRef.current) clearTimeout(msgTimerRef.current)
    }
  }, [])

  const toggleRule = async (ruleId) => {
    const data = await apiFetch(`/api/rules/${ruleId}/toggle`, { method: 'POST' }, {
      retries: 1,
      confirm: true,
      allowHttpError: true,
    })
    if (data?.error) {
      showMessage(data.error)
    } else if (data) {
      loadRules()
    }
  }

  const resetCooldowns = async () => {
    const data = await apiFetch('/api/rules/reset_cooldowns', { method: 'POST' }, {
      retries: 1,
      confirm: true,
      allowHttpError: true,
    })
    if (data?.error) {
      showMessage(data.error)
    } else if (data) {
      showMessage('Cooldowns reset')
    }
  }

  const categories = ['all', ...new Set(rules.map(r => r.category).filter(Boolean))]
  const filtered = categoryFilter === 'all' ? rules : rules.filter(r => r.category === categoryFilter)

  return (
    <div className="p-3 text-xs">
      {msg && <div className="px-2 py-1 rounded mb-2 text-[10px]" style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>{msg}</div>}

      {/* Category filters + reset */}
      <div className="flex items-center gap-1 mb-2 flex-wrap">
        {categories.map(c => (
          <button key={c}
                  onClick={() => setCategoryFilter(c)}
                  className="px-2 py-0.5 rounded border text-[10px] font-medium capitalize"
                  style={{
                    background: categoryFilter === c ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                    borderColor: categoryFilter === c ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                    color: categoryFilter === c ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  }}>
            {c}
          </button>
        ))}
        <button onClick={resetCooldowns}
                className="px-2 py-0.5 rounded border text-[10px] font-medium ml-auto"
                style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-warning)' }}>
          Reset Cooldowns
        </button>
      </div>

      {/* Rules table */}
      <table className="w-full">
        <thead>
          <tr style={{ background: 'var(--aegis-bg3)' }}>
            <th className="px-2 py-1 text-left font-medium" style={{ color: 'var(--aegis-muted)' }}>Rule</th>
            <th className="px-2 py-1 text-left font-medium w-20" style={{ color: 'var(--aegis-muted)' }}>Category</th>
            <th className="px-2 py-1 text-left font-medium w-16" style={{ color: 'var(--aegis-muted)' }}>Severity</th>
            <th className="px-2 py-1 text-left font-medium w-12" style={{ color: 'var(--aegis-muted)' }}>Hits</th>
            <th className="px-2 py-1 text-center font-medium w-16" style={{ color: 'var(--aegis-muted)' }}>Active</th>
          </tr>
        </thead>
        <tbody>
          {filtered.map((r, i) => {
            const isExpanded = expandedRule === r.id
            return (
              <tr key={r.id || i} style={{ borderBottom: '1px solid var(--aegis-border)' }}>
                <td colSpan={isExpanded ? 5 : 1} className={isExpanded ? 'px-0 py-0' : 'px-2 py-1.5'}>
                  {isExpanded ? (
                    <div>
                      {/* Collapsed row (repeated inside expanded) */}
                      <div className="flex items-center px-2 py-1.5 cursor-pointer"
                           role="button"
                           tabIndex={0}
                           onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setExpandedRule(null) } }}
                           onClick={() => setExpandedRule(null)}>
                        <div className="flex items-center gap-1 flex-1">
                          <span style={{ color: 'var(--aegis-muted)', fontSize: '8px' }}>▼</span>
                          <span className="font-medium">{r.name || r.id}</span>
                        </div>
                        <span className="px-1 rounded text-[9px] mr-3" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                          {r.category || '-'}
                        </span>
                        <span className="w-16 text-left mr-3" style={{ color: SEV_COLORS[r.severity] || 'var(--aegis-muted)' }}>
                          {r.severity || '-'}
                        </span>
                        <span className="w-12 text-left mr-3" style={{ color: 'var(--aegis-muted)' }}>{r.triggers ?? 0}</span>
                        <button onClick={(e) => { e.stopPropagation(); toggleRule(r.id) }}
                                className="px-2 py-0.5 rounded text-[10px] font-bold w-16 text-center"
                                style={{
                                  background: r.enabled ? 'var(--aegis-success)' : 'var(--aegis-bg)',
                                  color: r.enabled ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                                  border: r.enabled ? 'none' : '1px solid var(--aegis-border)',
                                }}>
                          {r.enabled ? 'ON' : 'OFF'}
                        </button>
                      </div>
                      {/* Detail panel */}
                      <div className="px-3 py-2 mx-2 mb-2 rounded" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                        <div className="text-[11px] leading-relaxed mb-2" style={{ color: 'var(--aegis-text)' }}>
                          {r.description || 'No description available.'}
                        </div>
                        <div className="flex gap-4 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                          <span>ID: <span style={{ color: 'var(--aegis-accent)' }}>{r.id}</span></span>
                          <span>Cooldown: {r.cooldown_sec}s</span>
                          <span>Score: +{r.score_points} pts</span>
                          <span>Triggers: {r.triggers ?? 0}</span>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-center gap-1 cursor-pointer"
                         role="button"
                         tabIndex={0}
                         onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setExpandedRule(r.id) } }}
                         onClick={() => setExpandedRule(r.id)}>
                      <span style={{ color: 'var(--aegis-muted)', fontSize: '8px' }}>▶</span>
                      <span className="font-medium">{r.name || r.id}</span>
                    </div>
                  )}
                </td>
                {!isExpanded && (
                  <>
                    <td className="px-2 py-1.5">
                      <span className="px-1 rounded text-[9px]" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                        {r.category || '-'}
                      </span>
                    </td>
                    <td className="px-2 py-1.5" style={{ color: SEV_COLORS[r.severity] || 'var(--aegis-muted)' }}>
                      {r.severity || '-'}
                    </td>
                    <td className="px-2 py-1.5" style={{ color: 'var(--aegis-muted)' }}>{r.triggers ?? r.hit_count ?? r.hits ?? 0}</td>
                    <td className="px-2 py-1.5 text-center">
                      <button onClick={(e) => { e.stopPropagation(); toggleRule(r.id) }}
                              className="px-2 py-0.5 rounded text-[10px] font-bold"
                              style={{
                                background: r.enabled ? 'var(--aegis-success)' : 'var(--aegis-bg)',
                                color: r.enabled ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                                border: r.enabled ? 'none' : '1px solid var(--aegis-border)',
                              }}>
                        {r.enabled ? 'ON' : 'OFF'}
                      </button>
                    </td>
                  </>
                )}
              </tr>
            )
          })}
          {filtered.length === 0 && (
            <tr><td colSpan={5} className="px-4 py-4 text-center" style={{ color: 'var(--aegis-muted)' }}>No rules loaded</td></tr>
          )}
        </tbody>
      </table>
    </div>
  )
}
