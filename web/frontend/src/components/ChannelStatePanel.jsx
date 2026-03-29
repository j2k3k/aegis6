import { useState, useEffect, useCallback, useMemo } from 'react'
import { useEventStore } from '../stores/eventStore'
import { apiFetch } from '../hooks/useApi'
import * as PS from './panelStyles'

/**
 * Channel State Dashboard — Sprint 2
 * Per-channel utilization, congestion heatmap, DFS events,
 * unexpected channel alerts, band summary.
 */

const BAND_COLORS = {
  '2.4GHz': 'var(--aegis-warning)',
  '5GHz':   'var(--aegis-accent)',
  '6GHz':   'var(--aegis-cyan)',
}

const congestionColor = (score) => {
  if (score >= 70) return 'var(--aegis-danger)'
  if (score >= 40) return 'var(--aegis-warning)'
  if (score >= 15) return 'var(--aegis-accent)'
  return 'var(--aegis-success)'
}

const cardP = { ...PS.card, padding: '12px 16px' }

export function ChannelStatePanel({ onClose }) {
  const channelStats = useEventStore(s => s.channelStats)
  const [tab, setTab] = useState('overview') // overview | channels | dfs | unexpected
  const [expectedChannels, setExpectedChannels] = useState({})
  const [loading, setLoading] = useState(false)

  // Fetch expected channel config
  useEffect(() => {
    apiFetch('/api/channels/expected').then(d => {
      if (d) setExpectedChannels(d)
    })
  }, [])

  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose])

  const channels = channelStats?.channels || []
  const bandSummary = channelStats?.band_summary || {}
  const unexpectedChannels = channelStats?.unexpected_channels || []
  const dfsEvents = channelStats?.dfs_events || []
  const totalActive = channelStats?.total_channels_active || 0
  const congestionMap = channelStats?.congestion_heatmap || {}

  // Sort channels by band then channel number
  const sortedChannels = useMemo(() =>
    [...channels].sort((a, b) => {
      const bandOrder = { '2.4GHz': 0, '5GHz': 1, '6GHz': 2 }
      const bo = (bandOrder[a.band] || 0) - (bandOrder[b.band] || 0)
      return bo !== 0 ? bo : a.channel - b.channel
    }), [channels])

  // Group by band for heatmap
  const byBand = useMemo(() => {
    const m = {}
    for (const ch of sortedChannels) {
      if (!m[ch.band]) m[ch.band] = []
      m[ch.band].push(ch)
    }
    return m
  }, [sortedChannels])

  return (
    <div style={PS.overlay} onClick={onClose}>
      <div style={PS.modal(820)} onClick={e => e.stopPropagation()}>
        {/* Header */}
        <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--aegis-border)', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <ChannelIcon />
            <span style={{ fontSize: 14, fontWeight: 700, color: 'var(--aegis-text)' }}>Channel State</span>
            <span style={{ fontSize: 11, color: 'var(--aegis-muted)' }}>{totalActive} active channels</span>
          </div>
          <button onClick={onClose} style={{ background: 'none', border: 'none', color: 'var(--aegis-muted)', cursor: 'pointer', fontSize: 18 }}>&times;</button>
        </div>

        {/* Tabs */}
        <div style={{ display: 'flex', gap: 0, borderBottom: '1px solid var(--aegis-border)' }}>
          {['overview', 'channels', 'dfs', 'unexpected'].map(t => (
            <button key={t} onClick={() => setTab(t)}
              style={{
                flex: 1, padding: '10px 0', fontSize: 11, fontWeight: 600, cursor: 'pointer',
                background: tab === t ? 'var(--aegis-bg)' : 'transparent',
                color: tab === t ? 'var(--aegis-accent)' : 'var(--aegis-muted)',
                border: 'none', borderBottom: tab === t ? '2px solid var(--aegis-accent)' : '2px solid transparent',
                textTransform: 'uppercase', letterSpacing: '0.5px',
              }}>
              {t === 'unexpected' ? `Unexpected (${unexpectedChannels.length})` :
               t === 'dfs' ? `DFS (${dfsEvents.length})` : t}
            </button>
          ))}
        </div>

        {/* Body */}
        <div style={{ padding: 16, overflowY: 'auto', flex: 1 }}>
          {!channels.length && (
            <div style={{ textAlign: 'center', padding: 40, color: 'var(--aegis-muted)', fontSize: 12 }}>
              No channel data yet — waiting for SSE updates
            </div>
          )}

          {tab === 'overview' && channels.length > 0 && <OverviewTab bandSummary={bandSummary} totalActive={totalActive} byBand={byBand} />}
          {tab === 'channels' && channels.length > 0 && <ChannelsTab channels={sortedChannels} byBand={byBand} />}
          {tab === 'dfs' && <DfsTab events={dfsEvents} />}
          {tab === 'unexpected' && <UnexpectedTab items={unexpectedChannels} />}
        </div>
      </div>
    </div>
  )
}

/* ── Overview Tab ── */
function OverviewTab({ bandSummary, totalActive, byBand }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Band Summary Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 10 }}>
        {Object.entries(bandSummary).map(([band, info]) => (
          <div key={band} style={cardP}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
              <div style={{ width: 10, height: 10, borderRadius: '50%', background: BAND_COLORS[band] || 'var(--aegis-muted)' }} />
              <span style={{ fontSize: 13, fontWeight: 700, color: 'var(--aegis-text)' }}>{band}</span>
            </div>
            <div style={{ display: 'flex', gap: 16 }}>
              <StatBox label="Channels" value={info.channels_active} />
              <StatBox label="Devices" value={info.total_devices} />
              <StatBox label="Avg Congestion" value={info.avg_congestion} color={congestionColor(info.avg_congestion)} />
            </div>
          </div>
        ))}
      </div>

      {/* Congestion Heatmap */}
      <div style={cardP}>
        <div style={PS.sectionTitle}>Congestion Heatmap</div>
        {Object.entries(byBand).map(([band, chs]) => (
          <div key={band} style={{ marginBottom: 12 }}>
            <div style={{ fontSize: 10, fontWeight: 600, color: BAND_COLORS[band], marginBottom: 6 }}>{band}</div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
              {chs.map(ch => (
                <div key={ch.channel} title={`Ch ${ch.channel}: ${ch.congestion_score}/100 congestion, ${ch.device_count} devices, ${ch.ap_count} APs`}
                  style={{
                    width: 36, height: 36, borderRadius: 4,
                    display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center',
                    background: `color-mix(in srgb, ${congestionColor(ch.congestion_score)} ${Math.max(15, ch.congestion_score)}%, var(--aegis-bg))`,
                    border: `1px solid color-mix(in srgb, ${congestionColor(ch.congestion_score)} 40%, transparent)`,
                    cursor: 'default',
                  }}>
                  <span style={{ fontSize: 9, fontWeight: 700, color: 'var(--aegis-text)' }}>{ch.channel}</span>
                  <span style={{ fontSize: 7, color: 'var(--aegis-muted)' }}>{ch.congestion_score}</span>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}

/* ── Channels Tab ── */
function ChannelsTab({ channels, byBand }) {
  return (
    <div style={cardP}>
      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 11 }}>
        <thead>
          <tr style={{ borderBottom: '1px solid var(--aegis-border)' }}>
            {['Ch', 'Band', 'Freq', 'DFS', 'Devices', 'APs', 'Clients', 'Avg RSSI', 'Noise', 'Congestion', 'Alerts', 'MAB Pulls'].map(h => (
              <th key={h} style={{ padding: '6px 8px', textAlign: 'left', fontSize: 10, fontWeight: 700, color: 'var(--aegis-muted)', textTransform: 'uppercase' }}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {channels.map(ch => (
            <tr key={ch.channel} style={{ borderBottom: '1px solid var(--aegis-border)' }}>
              <td style={cellS}><span style={{ fontWeight: 700 }}>{ch.channel}</span></td>
              <td style={cellS}><span style={{ color: BAND_COLORS[ch.band] }}>{ch.band}</span></td>
              <td style={cellS}>{ch.frequency_mhz}</td>
              <td style={cellS}>{ch.is_dfs ? <DfsIcon /> : '—'}</td>
              <td style={cellS}>{ch.device_count}</td>
              <td style={cellS}>{ch.ap_count}</td>
              <td style={cellS}>{ch.client_count}</td>
              <td style={cellS}>{ch.avg_rssi} dBm</td>
              <td style={cellS}>{ch.noise_floor} dBm</td>
              <td style={cellS}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <div style={{ width: 40, height: 6, borderRadius: 3, background: 'var(--aegis-bg2)', overflow: 'hidden' }}>
                    <div style={{ width: `${ch.congestion_score}%`, height: '100%', borderRadius: 3, background: congestionColor(ch.congestion_score) }} />
                  </div>
                  <span style={{ color: congestionColor(ch.congestion_score), fontWeight: 600 }}>{ch.congestion_score}</span>
                </div>
              </td>
              <td style={cellS}>{ch.alert_count || '—'}</td>
              <td style={cellS}>{ch.mab_pulls || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

const cellS = { padding: '6px 8px', color: 'var(--aegis-text)' }

/* ── DFS Tab ── */
function DfsTab({ events }) {
  if (!events.length) {
    return <div style={{ textAlign: 'center', padding: 40, color: 'var(--aegis-muted)', fontSize: 12 }}>No DFS events in the last hour</div>
  }
  return (
    <div style={cardP}>
      <div style={PS.sectionTitle}>DFS Events (last hour)</div>
      {events.map((ev, i) => (
        <div key={i} style={{ display: 'flex', gap: 12, padding: '8px 0', borderBottom: i < events.length - 1 ? '1px solid var(--aegis-border)' : 'none' }}>
          <span style={{ fontSize: 10, color: 'var(--aegis-muted)', minWidth: 60 }}>{new Date(ev.timestamp * 1000).toLocaleTimeString()}</span>
          <span style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-warning)', minWidth: 30 }}>Ch {ev.channel}</span>
          <span style={{ fontSize: 11, fontWeight: 600, color: ev.event_type === 'radar' ? 'var(--aegis-danger)' : 'var(--aegis-accent)' }}>{ev.event_type}</span>
          <span style={{ fontSize: 11, color: 'var(--aegis-text)', flex: 1 }}>{ev.details}</span>
        </div>
      ))}
    </div>
  )
}

/* ── Unexpected Channel Tab ── */
function UnexpectedTab({ items }) {
  if (!items.length) {
    return <div style={{ textAlign: 'center', padding: 40, color: 'var(--aegis-muted)', fontSize: 12 }}>No unexpected channel observations</div>
  }
  return (
    <div style={cardP}>
      <div style={PS.sectionTitle}>SSIDs on Unexpected Channels</div>
      {items.map((item, i) => (
        <div key={i} style={{ display: 'flex', gap: 12, padding: '8px 0', borderBottom: i < items.length - 1 ? '1px solid var(--aegis-border)' : 'none', alignItems: 'center' }}>
          <WarningIcon />
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)' }}>{item.ssid}</div>
            <div style={{ fontSize: 10, color: 'var(--aegis-muted)' }}>{item.bssid}</div>
          </div>
          <div style={{ textAlign: 'right' }}>
            <div style={{ fontSize: 11, color: 'var(--aegis-warning)', fontWeight: 600 }}>Ch {item.observed_channel}</div>
            <div style={{ fontSize: 10, color: 'var(--aegis-muted)' }}>Expected: {(item.expected_channels || []).join(', ')}</div>
          </div>
        </div>
      ))}
    </div>
  )
}

/* ── Small helpers ── */
function StatBox({ label, value, color }) {
  return (
    <div>
      <div style={{ fontSize: 18, fontWeight: 700, color: color || 'var(--aegis-text)' }}>{value}</div>
      <div style={{ fontSize: 9, color: 'var(--aegis-muted)', textTransform: 'uppercase' }}>{label}</div>
    </div>
  )
}

function ChannelIcon() {
  return (
    <svg width={16} height={16} viewBox="0 0 24 24" fill="none" stroke="var(--aegis-accent)" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <path d="M2 20h.01" /><path d="M7 20v-4" /><path d="M12 20v-8" /><path d="M17 20V8" /><path d="M22 4v16" />
    </svg>
  )
}

function DfsIcon() {
  return (
    <svg width={12} height={12} viewBox="0 0 24 24" fill="none" stroke="var(--aegis-warning)" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <path d="M13 2 3 14h9l-1 8 10-12h-9l1-8Z" />
    </svg>
  )
}

function WarningIcon() {
  return (
    <svg width={14} height={14} viewBox="0 0 24 24" fill="none" stroke="var(--aegis-warning)" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z" />
      <line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" />
    </svg>
  )
}
