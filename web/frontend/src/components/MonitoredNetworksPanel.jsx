import { useState, useEffect, useCallback, useRef } from 'react'
import { apiFetch } from '../hooks/useApi'
import * as PS from './panelStyles'
import { IconWifi } from './Icons'

/**
 * Monitored Networks Panel — Sprint 5
 * Define expected-state network definitions and view compliance status.
 * Tabs: Status, Networks, Discover
 */

const cardP = { ...PS.card, padding: '12px 16px' }

const STATUS_COLORS = {
  compliant:  { bg: 'color-mix(in srgb, var(--aegis-success) 10%, transparent)', fg: 'var(--aegis-success)', border: 'color-mix(in srgb, var(--aegis-success) 30%, transparent)' },
  violation:  { bg: 'color-mix(in srgb, var(--aegis-danger) 10%, transparent)',  fg: 'var(--aegis-danger)',  border: 'color-mix(in srgb, var(--aegis-danger) 30%, transparent)' },
}

export function MonitoredNetworksPanel({ onClose }) {
  const [tab, setTab] = useState('status')
  const [networks, setNetworks] = useState([])
  const [status, setStatus] = useState([])
  const [discoveries, setDiscoveries] = useState([])
  const [loading, setLoading] = useState(false)
  const [msg, setMsg] = useState('')
  const flashTimerRef = useRef(null)

  const flash = useCallback((text) => {
    setMsg(text)
    window.clearTimeout(flashTimerRef.current)
    flashTimerRef.current = window.setTimeout(() => setMsg(''), 3000)
  }, [])

  const refresh = useCallback(async () => {
    setLoading(true)
    const [nets, st] = await Promise.all([
      apiFetch('/api/networks/monitored'),
      apiFetch('/api/networks/monitored/status'),
    ])
    if (nets) setNetworks(nets)
    if (st) setStatus(st)
    setLoading(false)
  }, [])

  useEffect(() => { refresh() }, [refresh])

  useEffect(() => () => window.clearTimeout(flashTimerRef.current), [])

  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose])

  const handleDiscover = async () => {
    setLoading(true)
    const d = await apiFetch('/api/networks/monitored/discover', {}, { allowHttpError: true })
    if (d?.error) {
      flash(d.error)
    } else if (d) {
      setDiscoveries(d)
      setTab('discover')
    } else {
      flash('Failed to discover monitored networks')
    }
    setLoading(false)
  }

  const handleAddFromDiscovery = async (proposal) => {
    const result = await apiFetch('/api/networks/monitored/add', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ssid: proposal.ssid,
        expected_bssids: proposal.expected_bssids,
        expected_channels: proposal.expected_channels,
        expected_security: proposal.expected_security,
      }),
    }, { confirm: true, allowHttpError: true })
    if (result?.error) {
      flash(result.error)
      return
    }
    if (!result) {
      flash('Failed to add monitored network')
      return
    }
    flash(`Monitoring ${proposal.ssid}`)
    refresh()
  }

  const handleRemove = async (ssid) => {
    const result = await apiFetch('/api/networks/monitored/remove', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ssid }),
    }, { confirm: true, allowHttpError: true })
    if (result?.error) {
      flash(result.error)
      return
    }
    if (!result) {
      flash('Failed to remove monitored network')
      return
    }
    flash(`Removed ${ssid}`)
    refresh()
  }

  const handleToggle = async (ssid, enabled) => {
    const result = await apiFetch('/api/networks/monitored/update', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ssid, enabled: !enabled }),
    }, { confirm: true, allowHttpError: true })
    if (result?.error) {
      flash(result.error)
      return
    }
    if (!result) {
      flash('Failed to update monitored network')
      return
    }
    flash(`${ssid} ${enabled ? 'disabled' : 'enabled'}`)
    refresh()
  }

  const compliantCount = status.filter(s => s.status === 'compliant').length
  const violationCount = status.filter(s => s.status === 'violation').length

  return (
    <div style={PS.overlay} onClick={onClose}>
      <div style={PS.modal(780)} onClick={e => e.stopPropagation()}>
        {msg && (
          <div style={{
            margin: '16px 20px 0',
            padding: '6px 10px',
            borderRadius: 6,
            fontSize: 11,
            background: 'var(--aegis-accent)',
            color: '#fff',
          }}>
            {msg}
          </div>
        )}
        {/* Header */}
        <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--aegis-border)', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <IconWifi size={16} style={{ color: 'var(--aegis-accent)' }} />
            <span style={{ fontSize: 14, fontWeight: 700, color: 'var(--aegis-text)' }}>Monitored Networks</span>
            <span style={{ fontSize: 11, color: 'var(--aegis-muted)' }}>{networks.length} defined</span>
            {violationCount > 0 && (
              <span style={{ fontSize: 9, fontWeight: 700, padding: '2px 6px', borderRadius: 3, background: STATUS_COLORS.violation.bg, color: STATUS_COLORS.violation.fg, border: `1px solid ${STATUS_COLORS.violation.border}` }}>
                {violationCount} violation{violationCount > 1 ? 's' : ''}
              </span>
            )}
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <button onClick={handleDiscover} style={{ ...PS.btnGhost, padding: '6px 12px', fontSize: 11 }}>
              Auto-Discover
            </button>
            <button onClick={onClose} style={{ background: 'none', border: 'none', color: 'var(--aegis-muted)', cursor: 'pointer', fontSize: 18 }}>&times;</button>
          </div>
        </div>

        {/* Tabs */}
        <div style={{ display: 'flex', gap: 0, borderBottom: '1px solid var(--aegis-border)' }}>
          {['status', 'networks', 'discover'].map(t => (
            <button key={t} onClick={() => setTab(t)}
              style={{
                flex: 1, padding: '10px 0', fontSize: 11, fontWeight: 600, cursor: 'pointer',
                background: tab === t ? 'var(--aegis-bg)' : 'transparent',
                color: tab === t ? 'var(--aegis-accent)' : 'var(--aegis-muted)',
                border: 'none', borderBottom: tab === t ? '2px solid var(--aegis-accent)' : '2px solid transparent',
                textTransform: 'uppercase', letterSpacing: '0.5px',
              }}>
              {t === 'status' ? `Status (${compliantCount}/${status.length})` :
               t === 'discover' ? `Discover (${discoveries.length})` : t}
            </button>
          ))}
        </div>

        {/* Body */}
        <div style={{ padding: 16, overflowY: 'auto', flex: 1 }}>
          {loading && <div style={{ textAlign: 'center', padding: 20, color: 'var(--aegis-muted)', fontSize: 11 }}>Loading...</div>}

          {tab === 'status' && !loading && <StatusTab status={status} />}
          {tab === 'networks' && !loading && <NetworksTab networks={networks} onRemove={handleRemove} onToggle={handleToggle} />}
          {tab === 'discover' && !loading && <DiscoverTab discoveries={discoveries} onAdd={handleAddFromDiscovery} />}
        </div>
      </div>
    </div>
  )
}

/* ── Status Tab ── */
function StatusTab({ status }) {
  if (!status.length) {
    return <div style={{ textAlign: 'center', padding: 40, color: 'var(--aegis-muted)', fontSize: 12 }}>No monitored networks defined yet — use Auto-Discover to get started</div>
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {status.map(s => {
        const colors = STATUS_COLORS[s.status] || STATUS_COLORS.compliant
        return (
          <div key={s.ssid} style={{ ...cardP, borderColor: colors.border, borderWidth: 1 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 13, fontWeight: 700, color: 'var(--aegis-text)' }}>{s.ssid}</span>
                <span style={{ fontSize: 9, fontWeight: 700, padding: '2px 6px', borderRadius: 3, background: colors.bg, color: colors.fg }}>
                  {s.status.toUpperCase()}
                </span>
              </div>
              <div style={{ fontSize: 10, color: 'var(--aegis-muted)' }}>
                {s.observed_bssids}/{s.expected_bssids} BSSIDs — {s.expected_security}
              </div>
            </div>
            {s.violations.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                {s.violations.map((v, i) => (
                  <div key={i} style={{ fontSize: 10, display: 'flex', gap: 6, alignItems: 'center' }}>
                    <WarningDot />
                    <span style={{ color: 'var(--aegis-danger)', fontWeight: 600 }}>{v.type.replace(/_/g, ' ')}</span>
                    {v.bssid && <span style={{ color: 'var(--aegis-muted)', fontFamily: 'monospace' }}>{v.bssid}</span>}
                    {v.channel && <span style={{ color: 'var(--aegis-muted)' }}>Ch {v.channel}</span>}
                    {v.observed && <span style={{ color: 'var(--aegis-muted)' }}>{v.observed} (expected {v.expected})</span>}
                  </div>
                ))}
              </div>
            )}
            {s.violations.length === 0 && (
              <div style={{ fontSize: 10, color: 'var(--aegis-success)' }}>
                All checks passing — {s.observed_bssids} BSSIDs on channels {s.observed_channels.join(', ') || 'none'}
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}

/* ── Networks Tab ── */
function NetworksTab({ networks, onRemove, onToggle }) {
  if (!networks.length) {
    return <div style={{ textAlign: 'center', padding: 40, color: 'var(--aegis-muted)', fontSize: 12 }}>No monitored networks defined</div>
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {networks.map(n => (
        <div key={n.ssid} style={{ ...cardP, opacity: n.enabled ? 1 : 0.5 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 4 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--aegis-text)' }}>{n.ssid}</span>
              {!n.enabled && <span style={{ fontSize: 9, color: 'var(--aegis-muted)', fontWeight: 600 }}>DISABLED</span>}
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              <button onClick={() => onToggle(n.ssid, n.enabled)}
                style={{ ...PS.btnGhost, padding: '3px 8px', fontSize: 9 }}>
                {n.enabled ? 'Disable' : 'Enable'}
              </button>
              <button onClick={() => onRemove(n.ssid)}
                style={{ ...PS.btnGhost, padding: '3px 8px', fontSize: 9, color: 'var(--aegis-danger)', borderColor: 'var(--aegis-danger)' }}>
                Remove
              </button>
            </div>
          </div>
          <div style={{ fontSize: 10, color: 'var(--aegis-muted)', display: 'flex', gap: 16, flexWrap: 'wrap' }}>
            <span>BSSIDs: <b style={{ color: 'var(--aegis-text)' }}>{n.expected_bssids?.length || 0}</b></span>
            <span>Channels: <b style={{ color: 'var(--aegis-text)' }}>{n.expected_channels?.join(', ') || 'any'}</b></span>
            <span>Security: <b style={{ color: 'var(--aegis-text)' }}>{n.expected_security || 'any'}</b></span>
          </div>
          {n.notes && <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 4, fontStyle: 'italic' }}>{n.notes}</div>}
        </div>
      ))}
    </div>
  )
}

/* ── Discover Tab ── */
function DiscoverTab({ discoveries, onAdd }) {
  if (!discoveries.length) {
    return <div style={{ textAlign: 'center', padding: 40, color: 'var(--aegis-muted)', fontSize: 12 }}>Click "Auto-Discover" to scan current environment</div>
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginBottom: 4 }}>
        Found {discoveries.length} networks in current scan. Click "Monitor" to add to watched list.
      </div>
      {discoveries.map(d => (
        <div key={d.ssid} style={cardP}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <div>
              <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--aegis-text)' }}>{d.ssid}</span>
              <span style={{ fontSize: 10, color: 'var(--aegis-muted)', marginLeft: 8 }}>
                {d.bssid_count} BSSIDs — {d.expected_security} — Ch {d.expected_channels?.join(', ') || '?'}
              </span>
            </div>
            {d.already_monitored ? (
              <span style={{ fontSize: 9, fontWeight: 600, color: 'var(--aegis-success)' }}>Already monitored</span>
            ) : (
              <button onClick={() => onAdd(d)}
                style={{ ...PS.btnPrimary, padding: '4px 12px', fontSize: 10 }}>
                Monitor
              </button>
            )}
          </div>
        </div>
      ))}
    </div>
  )
}

/* ── Icons ── */
function WarningDot() {
  return (
    <svg width={8} height={8} viewBox="0 0 8 8">
      <circle cx={4} cy={4} r={4} fill="var(--aegis-danger)" />
    </svg>
  )
}
