import { useState, useEffect, useCallback, useRef } from 'react'
import { overlay, modal, card, btnGhost, sectionTitle } from './panelStyles'
import { authFetch } from '../lib/apiAuth'

const TABS = ['Overview', 'Sources', 'Reason Codes']

/* ── SVG Icons ─────────────────────────────────────────────────── */
const DisconnectIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M1 1l22 22"/>
    <path d="M16.72 11.06A10.94 10.94 0 0119 12.55"/>
    <path d="M5 12.55a10.94 10.94 0 015.17-2.39"/>
    <path d="M10.71 5.05A16 16 0 0122.56 9"/>
    <path d="M1.42 9a15.91 15.91 0 014.7-2.88"/>
    <path d="M8.53 16.11a6 6 0 016.95 0"/>
    <circle cx="12" cy="20" r="1"/>
  </svg>
)

const WarningIcon = () => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#f59e0b" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/>
    <line x1="12" y1="9" x2="12" y2="13"/>
    <line x1="12" y1="17" x2="12.01" y2="17"/>
  </svg>
)

const REASON_NAMES = {
  0: 'Unspecified',
  1: 'Unspecified reason',
  2: 'Auth no longer valid',
  3: 'Deauth leaving',
  4: 'Disassoc inactivity',
  5: 'Disassoc AP busy',
  6: 'Class 2 frame from non-auth',
  7: 'Class 3 frame from non-assoc',
  8: 'Disassoc leaving',
  9: 'STA not authenticated',
  10: 'Disassoc power cap',
  11: 'Disassoc sup channels',
  12: 'Reserved',
  13: 'Invalid IE',
  14: 'MIC failure',
  15: '4-way handshake timeout',
  16: 'Group key update timeout',
  34: 'Disassoc mesh reason',
}

const SUSPICIOUS_CODES = new Set([6, 7])

export default function DisconnectStatsPanel({ onClose }) {
  const [tab, setTab] = useState(0)
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const abortRef = useRef(null)
  const fetchData = useCallback(() => {
    if (abortRef.current) abortRef.current.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl
    authFetch('/api/deauth/disconnect_stats', { signal: ctrl.signal })
      .then(r => { if (!r.ok) throw new Error(r.status); return r.json() })
      .then(d => { setData(d); setLoading(false); setError(null) })
      .catch(e => { if (e.name !== 'AbortError') { setError(e.message); setLoading(false) } })
  }, [])

  useEffect(() => {
    fetchData()
    const iv = setInterval(fetchData, 10000)
    return () => { clearInterval(iv); if (abortRef.current) abortRef.current.abort() }
  }, [fetchData])

  return (
    <div style={overlay} onClick={e => e.target === e.currentTarget && onClose()}>
      <div style={modal(720)}>
        {/* Header */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '16px 20px', borderBottom: '1px solid var(--aegis-border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <DisconnectIcon />
            <span style={{ fontSize: 14, fontWeight: 700, color: 'var(--aegis-text)' }}>Disconnect Analytics</span>
            {data && <span style={{ fontSize: 11, color: 'var(--aegis-muted)', marginLeft: 8 }}>{data.tracked_sources} tracked source(s)</span>}
          </div>
          <button onClick={onClose} style={{ ...btnGhost, padding: '4px 10px' }}>ESC</button>
        </div>

        {/* Tabs */}
        <div style={{ display: 'flex', gap: 0, borderBottom: '1px solid var(--aegis-border)' }}>
          {TABS.map((t, i) => (
            <button key={t} onClick={() => setTab(i)} style={{
              padding: '10px 16px', fontSize: 11, fontWeight: 600, cursor: 'pointer',
              background: 'transparent', border: 'none', color: tab === i ? 'var(--aegis-accent)' : 'var(--aegis-muted)',
              borderBottom: tab === i ? '2px solid var(--aegis-accent)' : '2px solid transparent',
            }}>{t}</button>
          ))}
        </div>

        {/* Content */}
        <div style={{ flex: 1, overflow: 'auto', padding: 16 }}>
          {loading && <div style={{ color: 'var(--aegis-muted)', fontSize: 12, textAlign: 'center', padding: 40 }}>Loading...</div>}
          {error && <div style={{ color: '#ef4444', fontSize: 12, textAlign: 'center', padding: 40 }}>Error: {error}</div>}
          {data && !loading && tab === 0 && <OverviewTab data={data} />}
          {data && !loading && tab === 1 && <SourcesTab data={data} />}
          {data && !loading && tab === 2 && <ReasonCodesTab data={data} />}
        </div>
      </div>
    </div>
  )
}

/* ── Overview Tab ──────────────────────────────────────────────── */
function OverviewTab({ data }) {
  const { top_sources, reason_codes, tracked_sources } = data
  const totalRecent = top_sources.reduce((a, s) => a + s.rate_1m, 0)
  const hasSuspicious = Object.entries(reason_codes?.global_distribution || {}).some(
    ([code]) => SUSPICIOUS_CODES.has(Number(code))
  )

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {/* Summary cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10 }}>
        <StatCard label="Tracked Sources" value={tracked_sources} />
        <StatCard label="Total Rate (1m)" value={`${totalRecent.toFixed(0)}/min`} warn={totalRecent > 50} />
        <StatCard label="Suspicious Codes" value={hasSuspicious ? 'DETECTED' : 'None'} warn={hasSuspicious} />
      </div>

      {/* Top 5 active sources */}
      <div style={card}>
        <div style={{ padding: '10px 12px', ...sectionTitle }}>Top Active Sources (1min rate)</div>
        {top_sources.length === 0 && <div style={{ padding: '12px', fontSize: 11, color: 'var(--aegis-muted)' }}>No deauth activity recorded</div>}
        {top_sources.slice(0, 5).map(s => (
          <div key={s.mac} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '8px 12px', borderTop: '1px solid var(--aegis-border)' }}>
            <div>
              <span style={{ fontFamily: 'monospace', fontSize: 11, color: 'var(--aegis-text)' }}>{s.mac}</span>
              {s.is_targeted && <span style={{ marginLeft: 6, fontSize: 9, background: '#ef4444', color: '#fff', borderRadius: 4, padding: '1px 5px' }}>TARGETED</span>}
              {s.is_broadcast && <span style={{ marginLeft: 6, fontSize: 9, background: '#f59e0b', color: '#000', borderRadius: 4, padding: '1px 5px' }}>BROADCAST</span>}
            </div>
            <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
              <span style={{ fontSize: 11, color: 'var(--aegis-muted)' }}>{s.rate_1m.toFixed(0)}/min</span>
              <RateBar rate={s.rate_1m} baseline={s.baseline_mean || 0} />
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}

/* ── Sources Tab ───────────────────────────────────────────────── */
function SourcesTab({ data }) {
  const { top_sources } = data

  if (top_sources.length === 0) {
    return <div style={{ color: 'var(--aegis-muted)', fontSize: 12, textAlign: 'center', padding: 40 }}>No deauth sources recorded</div>
  }

  return (
    <div style={card}>
      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 11 }}>
        <thead>
          <tr style={{ borderBottom: '1px solid var(--aegis-border)' }}>
            {['Source', 'Total', '1m', '5m', '15m', 'Baseline', 'Targets', 'Type'].map(h => (
              <th key={h} style={{ padding: '8px 6px', textAlign: 'left', color: 'var(--aegis-muted)', fontWeight: 600, fontSize: 10, textTransform: 'uppercase' }}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {top_sources.map(s => {
            const overBaseline = s.baseline_mean > 0 && s.rate_1m > s.baseline_mean + 3 * (s.baseline_std || 1)
            return (
              <tr key={s.mac} style={{ borderBottom: '1px solid var(--aegis-border)', background: overBaseline ? 'rgba(239,68,68,0.08)' : 'transparent' }}>
                <td style={{ padding: '8px 6px', fontFamily: 'monospace', color: 'var(--aegis-text)' }}>{s.mac}</td>
                <td style={{ padding: '8px 6px', color: 'var(--aegis-muted)' }}>{s.total}</td>
                <td style={{ padding: '8px 6px', color: s.rate_1m > 10 ? '#ef4444' : 'var(--aegis-muted)', fontWeight: s.rate_1m > 10 ? 700 : 400 }}>{s.rate_1m.toFixed(0)}</td>
                <td style={{ padding: '8px 6px', color: 'var(--aegis-muted)' }}>{s.rate_5m.toFixed(1)}</td>
                <td style={{ padding: '8px 6px', color: 'var(--aegis-muted)' }}>{s.rate_15m.toFixed(1)}</td>
                <td style={{ padding: '8px 6px', color: 'var(--aegis-muted)' }}>
                  {s.baseline_mean > 0 ? `${s.baseline_mean.toFixed(1)}\u00b1${s.baseline_std.toFixed(1)}` : '--'}
                </td>
                <td style={{ padding: '8px 6px', color: 'var(--aegis-muted)' }}>{s.unique_targets}</td>
                <td style={{ padding: '8px 6px' }}>
                  {s.is_targeted && <span style={{ fontSize: 9, background: '#ef4444', color: '#fff', borderRadius: 4, padding: '1px 5px' }}>targeted</span>}
                  {s.is_broadcast && <span style={{ fontSize: 9, background: '#f59e0b', color: '#000', borderRadius: 4, padding: '1px 5px' }}>broadcast</span>}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

/* ── Reason Codes Tab ──────────────────────────────────────────── */
function ReasonCodesTab({ data }) {
  const rc = data.reason_codes || {}
  const globalDist = rc.global_distribution || {}
  const perSource = rc.per_source || {}
  const entries = Object.entries(globalDist).sort((a, b) => b[1] - a[1])
  const total = entries.reduce((a, [, v]) => a + v, 0)

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {/* Global distribution */}
      <div style={card}>
        <div style={{ padding: '10px 12px', ...sectionTitle }}>Global Reason Code Distribution</div>
        {entries.length === 0 && <div style={{ padding: '12px', fontSize: 11, color: 'var(--aegis-muted)' }}>No reason codes recorded</div>}
        {entries.map(([code, count]) => {
          const codeNum = Number(code)
          const isSuspicious = SUSPICIOUS_CODES.has(codeNum)
          const pct = total > 0 ? (count / total) * 100 : 0
          const name = REASON_NAMES[codeNum] || `Code ${code}`
          return (
            <div key={code} style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '6px 12px', borderTop: '1px solid var(--aegis-border)', background: isSuspicious ? 'rgba(239,68,68,0.06)' : 'transparent' }}>
              {isSuspicious && <WarningIcon />}
              <span style={{ width: 80, fontFamily: 'monospace', fontSize: 11, color: isSuspicious ? '#ef4444' : 'var(--aegis-text)', fontWeight: isSuspicious ? 700 : 400 }}>
                Reason {code}
              </span>
              <span style={{ flex: 1, fontSize: 11, color: 'var(--aegis-muted)' }}>{name}</span>
              <div style={{ width: 100, height: 6, background: 'var(--aegis-bg)', borderRadius: 3, overflow: 'hidden' }}>
                <div style={{ width: `${Math.min(pct, 100)}%`, height: '100%', background: isSuspicious ? '#ef4444' : 'var(--aegis-accent)', borderRadius: 3 }} />
              </div>
              <span style={{ width: 50, textAlign: 'right', fontSize: 11, color: 'var(--aegis-muted)' }}>{count}</span>
              <span style={{ width: 40, textAlign: 'right', fontSize: 10, color: 'var(--aegis-muted)' }}>{pct.toFixed(0)}%</span>
            </div>
          )
        })}
      </div>

      {/* Per-source breakdown (only sources with suspicious codes) */}
      {Object.entries(perSource).filter(([, codes]) => Object.keys(codes).some(c => SUSPICIOUS_CODES.has(Number(c)))).length > 0 && (
        <div style={card}>
          <div style={{ padding: '10px 12px', ...sectionTitle, display: 'flex', alignItems: 'center', gap: 6 }}>
            <WarningIcon /> Sources with Suspicious Reason Codes
          </div>
          {Object.entries(perSource)
            .filter(([, codes]) => Object.keys(codes).some(c => SUSPICIOUS_CODES.has(Number(c))))
            .map(([src, codes]) => (
              <div key={src} style={{ padding: '8px 12px', borderTop: '1px solid var(--aegis-border)' }}>
                <span style={{ fontFamily: 'monospace', fontSize: 11, color: '#ef4444', fontWeight: 600 }}>{src}</span>
                <div style={{ display: 'flex', gap: 8, marginTop: 4, flexWrap: 'wrap' }}>
                  {Object.entries(codes).map(([code, cnt]) => (
                    <span key={code} style={{
                      fontSize: 10, padding: '2px 6px', borderRadius: 4,
                      background: SUSPICIOUS_CODES.has(Number(code)) ? 'rgba(239,68,68,0.15)' : 'var(--aegis-bg)',
                      color: SUSPICIOUS_CODES.has(Number(code)) ? '#ef4444' : 'var(--aegis-muted)',
                    }}>
                      R{code}: {cnt}
                    </span>
                  ))}
                </div>
              </div>
            ))}
        </div>
      )}
    </div>
  )
}

/* ── Helpers ────────────────────────────────────────────────────── */
function StatCard({ label, value, warn }) {
  return (
    <div style={{ ...card, padding: 12, textAlign: 'center' }}>
      <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginBottom: 4, textTransform: 'uppercase', fontWeight: 600 }}>{label}</div>
      <div style={{ fontSize: 18, fontWeight: 700, color: warn ? '#ef4444' : 'var(--aegis-text)' }}>{value}</div>
    </div>
  )
}

function RateBar({ rate, baseline }) {
  const max = Math.max(rate, baseline * 3, 20)
  const w = Math.min((rate / max) * 60, 60)
  const bw = baseline > 0 ? Math.min((baseline / max) * 60, 60) : 0
  const overBaseline = baseline > 0 && rate > baseline * 3
  return (
    <div style={{ position: 'relative', width: 60, height: 8, background: 'var(--aegis-bg)', borderRadius: 4, overflow: 'hidden' }}>
      <div style={{ position: 'absolute', left: 0, top: 0, height: '100%', width: w, background: overBaseline ? '#ef4444' : 'var(--aegis-accent)', borderRadius: 4 }} />
      {bw > 0 && <div style={{ position: 'absolute', left: bw, top: 0, width: 1, height: '100%', background: '#f59e0b' }} />}
    </div>
  )
}
