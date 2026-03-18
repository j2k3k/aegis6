import { useState, useEffect } from 'react'

export function RulesEngine() {
  const [rules, setRules] = useState([])
  const [categoryFilter, setCategoryFilter] = useState('all')
  const [msg, setMsg] = useState('')

  const loadRules = async () => {
    try {
      const res = await fetch('/api/rules')
      setRules(await res.json())
    } catch {}
  }

  useEffect(() => { loadRules() }, [])

  const toggleRule = async (ruleId) => {
    try {
      await fetch(`/api/rules/${ruleId}/toggle`, { method: 'POST' })
      loadRules()
    } catch {}
  }

  const resetCooldowns = async () => {
    try {
      await fetch('/api/rules/reset_cooldowns', { method: 'POST' })
      setMsg('Cooldowns reset')
      setTimeout(() => setMsg(''), 2000)
    } catch {}
  }

  const categories = ['all', ...new Set(rules.map(r => r.category).filter(Boolean))]
  const filtered = categoryFilter === 'all' ? rules : rules.filter(r => r.category === categoryFilter)

  return (
    <div className="p-3 text-xs">
      {msg && <div className="px-2 py-1 rounded mb-2 text-[10px]" style={{ background: 'var(--aegis-accent)', color: '#fff' }}>{msg}</div>}

      {/* Category filters + reset */}
      <div className="flex items-center gap-1 mb-2 flex-wrap">
        {categories.map(c => (
          <button key={c}
                  onClick={() => setCategoryFilter(c)}
                  className="px-2 py-0.5 rounded border text-[10px] font-medium capitalize"
                  style={{
                    background: categoryFilter === c ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                    borderColor: categoryFilter === c ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                    color: categoryFilter === c ? '#fff' : 'var(--aegis-muted)',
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
          {filtered.map((r, i) => (
            <tr key={r.id || i} style={{ borderBottom: '1px solid var(--aegis-border)' }}>
              <td className="px-2 py-1.5">
                <div className="font-medium">{r.name || r.id}</div>
                {r.description && <div className="text-[10px] mt-0.5" style={{ color: 'var(--aegis-muted)' }}>{r.description}</div>}
              </td>
              <td className="px-2 py-1.5">
                <span className="px-1 rounded text-[9px]" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                  {r.category || '-'}
                </span>
              </td>
              <td className="px-2 py-1.5" style={{ color: r.severity >= 4 ? 'var(--aegis-danger)' : 'var(--aegis-warning)' }}>
                {r.severity || '-'}
              </td>
              <td className="px-2 py-1.5" style={{ color: 'var(--aegis-muted)' }}>{r.hit_count ?? r.hits ?? 0}</td>
              <td className="px-2 py-1.5 text-center">
                <button onClick={() => toggleRule(r.id)}
                        className="px-2 py-0.5 rounded text-[10px] font-bold"
                        style={{
                          background: r.enabled ? 'var(--aegis-success)' : 'var(--aegis-bg)',
                          color: r.enabled ? '#fff' : 'var(--aegis-muted)',
                          border: r.enabled ? 'none' : '1px solid var(--aegis-border)',
                        }}>
                  {r.enabled ? 'ON' : 'OFF'}
                </button>
              </td>
            </tr>
          ))}
          {filtered.length === 0 && (
            <tr><td colSpan={5} className="px-4 py-4 text-center" style={{ color: 'var(--aegis-muted)' }}>No rules loaded</td></tr>
          )}
        </tbody>
      </table>
    </div>
  )
}
