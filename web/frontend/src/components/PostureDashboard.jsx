import { useState, useEffect, useCallback } from 'react'
import { IconX } from './Icons'
import { apiFetch } from '../hooks/useApi'
import * as PS from './panelStyles'

/**
 * Security Posture Dashboard — full-panel view of the RF environment.
 * Shows security breakdown, MFP/WiFi6 adoption, channel usage,
 * distance map, threat devices, vendor breakdown, and warnings.
 */

// Local alias for card with padding (panelStyles.card has no padding)
const cardP = { ...PS.card, padding: '12px 16px' }

export function PostureDashboard({ onClose }) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    const d = await apiFetch('/api/security/posture')
    if (d) setData(d)
    else setError('Failed to load posture data')
    setLoading(false)
  }, [])

  useEffect(() => { refresh() }, [refresh])

  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose])

  return (
    <div style={PS.overlay} onClick={onClose}>
      <div style={PS.modal(780)} onClick={e => e.stopPropagation()}>

        {/* Header */}
        <div style={{
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
          padding: '16px 24px', borderBottom: '1px solid var(--aegis-border)',
        }}>
          <div>
            <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: 0 }}>
              Security Posture
            </h2>
            <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 2 }}>
              RF environment analysis from all observed devices
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <button onClick={refresh} disabled={loading} style={{
              background: 'none', border: '1px solid var(--aegis-border)', borderRadius: 6,
              padding: '6px 12px', fontSize: 10, color: 'var(--aegis-muted)', cursor: 'pointer',
            }}>Refresh</button>
            <button onClick={onClose} style={{
              background: 'none', border: 'none', color: 'var(--aegis-muted)',
              cursor: 'pointer', padding: '4px 8px', display: 'flex', alignItems: 'center',
            }}>
              <IconX size={12} />
            </button>
          </div>
        </div>

        {/* Body */}
        <div style={{ flex: 1, overflow: 'auto', padding: 20, display: 'flex', flexDirection: 'column', gap: 16 }}>
          {loading && !data && (
            <div style={{ textAlign: 'center', padding: '40px 0', color: 'var(--aegis-muted)', fontSize: 12 }}>
              Analyzing environment...
            </div>
          )}
          {error && <div style={{ textAlign: 'center', padding: 20, color: 'var(--aegis-danger)', fontSize: 12 }}>{error}</div>}

          {data && (
            <>
              {/* Top row: Score + key stats */}
              <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', gap: 16, alignItems: 'start' }}>
                {/* Score circle */}
                <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 4 }}>
                  <div style={{
                    width: 80, height: 80, borderRadius: '50%',
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    border: `3px solid ${data.score >= 70 ? 'var(--aegis-success)' : data.score >= 40 ? 'var(--aegis-warning)' : 'var(--aegis-danger)'}`,
                    background: `color-mix(in srgb, ${data.score >= 70 ? 'var(--aegis-success)' : data.score >= 40 ? 'var(--aegis-warning)' : 'var(--aegis-danger)'} 8%, transparent)`,
                  }}>
                    <span style={{
                      fontSize: 28, fontWeight: 800,
                      color: data.score >= 70 ? 'var(--aegis-success)' : data.score >= 40 ? 'var(--aegis-warning)' : 'var(--aegis-danger)',
                    }}>{data.score}</span>
                  </div>
                  <div style={{ fontSize: 9, color: 'var(--aegis-muted)', textAlign: 'center' }}>Security Score</div>
                </div>

                {/* Stat cards */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 8 }}>
                  <StatCard label="Confirmed APs" value={data.total_aps} />
                  <StatCard label="Authorized" value={data.authorized_count} color="var(--aegis-success)" />
                  <StatCard label="Unauthorized" value={data.unauthorized_count} color={data.unauthorized_count > 0 ? 'var(--aegis-danger)' : undefined} />
                  <StatCard label="Unclassified" value={data.unclassified_devices || 0} color="var(--aegis-muted)" />
                  <StatCard label="MFP Enabled" value={data.mfp_count}
                    color={data.mfp_count === 0 && data.total_aps > 0 ? 'var(--aegis-warning)' : 'var(--aegis-cyan)'} />
                </div>
              </div>

              {/* Warnings */}
              {data.warnings?.length > 0 && (
                <div style={cardP}>
                  <div style={PS.sectionTitle}>Findings</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    {data.warnings.map((w, i) => (
                      <div key={i} style={{
                        display: 'flex', gap: 8, alignItems: 'flex-start',
                        padding: '6px 10px', borderRadius: 6, fontSize: 11,
                        background: w.includes('attack tool') || w.includes('open') || w.includes('WEP')
                          ? 'color-mix(in srgb, var(--aegis-danger) 6%, transparent)'
                          : w.includes('OT/ICS') || w.includes('WIDS')
                            ? 'color-mix(in srgb, var(--aegis-warning) 6%, transparent)'
                            : 'var(--aegis-bg)',
                        color: 'var(--aegis-text)', lineHeight: 1.5,
                      }}>
                        <span style={{
                          color: w.includes('attack tool') || w.includes('open') || w.includes('WEP')
                            ? 'var(--aegis-danger)'
                            : w.includes('OT/ICS') || w.includes('WIDS')
                              ? 'var(--aegis-warning)'
                              : 'var(--aegis-muted)',
                          fontWeight: 700, flexShrink: 0,
                        }}>
                          {w.includes('attack tool') || w.includes('open') || w.includes('WEP') ? '!' :
                           w.includes('OT/ICS') || w.includes('WIDS') ? '~' : '-'}
                        </span>
                        {w}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Security breakdown + Band distribution */}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                {/* Security types bar chart */}
                <div style={cardP}>
                  <div style={PS.sectionTitle}>Encryption</div>
                  {Object.entries(data.security_breakdown || {}).sort((a, b) => b[1] - a[1]).map(([sec, count]) => (
                    <div key={sec} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                      <span style={{
                        fontSize: 10, fontWeight: 600, width: 65, textAlign: 'right',
                        color: sec === 'OPEN' || sec === 'WEP' ? 'var(--aegis-danger)' :
                               sec === 'WPA3-SAE' ? 'var(--aegis-success)' : 'var(--aegis-text)',
                      }}>{sec}</span>
                      <div style={{ flex: 1, height: 14, borderRadius: 3, background: 'var(--aegis-bg2)', overflow: 'hidden' }}>
                        <div style={{
                          height: '100%', borderRadius: 3,
                          width: `${data.total_aps > 0 ? (count / data.total_aps) * 100 : 0}%`,
                          background: sec === 'OPEN' || sec === 'WEP' ? 'var(--aegis-danger)' :
                                      sec === 'WPA3-SAE' ? 'var(--aegis-success)' : 'var(--aegis-accent)',
                          transition: 'width 0.3s',
                        }} />
                      </div>
                      <span style={{ fontSize: 10, color: 'var(--aegis-muted)', width: 24, textAlign: 'right', fontVariantNumeric: 'tabular-nums' }}>{count}</span>
                    </div>
                  ))}
                </div>

                {/* Band distribution */}
                <div style={cardP}>
                  <div style={PS.sectionTitle}>Band Distribution</div>
                  {Object.entries(data.band_distribution || {}).filter(([_, c]) => c > 0).map(([band, count]) => (
                    <div key={band} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                      <span style={{ fontSize: 10, fontWeight: 600, width: 50, textAlign: 'right', color: 'var(--aegis-text)' }}>{band}</span>
                      <div style={{ flex: 1, height: 14, borderRadius: 3, background: 'var(--aegis-bg2)', overflow: 'hidden' }}>
                        <div style={{
                          height: '100%', borderRadius: 3,
                          width: `${data.total_aps > 0 ? (count / data.total_aps) * 100 : 0}%`,
                          background: band === '6GHz' ? 'var(--aegis-cyan)' : band === '5GHz' ? 'var(--aegis-accent)' : 'var(--aegis-success)',
                        }} />
                      </div>
                      <span style={{ fontSize: 10, color: 'var(--aegis-muted)', width: 24, textAlign: 'right', fontVariantNumeric: 'tabular-nums' }}>{count}</span>
                    </div>
                  ))}
                  <div style={{ marginTop: 10 }}>
                    <div style={{ display: 'flex', gap: 12 }}>
                      <MiniStat label="WiFi 6" value={data.wifi6_count} color="var(--aegis-cyan)" />
                      <MiniStat label="MFP" value={data.mfp_count} color="var(--aegis-success)" />
                    </div>
                  </div>
                </div>
              </div>

              {/* Threat devices */}
              {data.threat_devices?.length > 0 && (
                <div style={{ ...cardP, borderColor: 'color-mix(in srgb, var(--aegis-danger) 30%, transparent)' }}>
                  <div style={{ ...PS.sectionTitle, color: 'var(--aegis-danger)' }}>Threat Tool Signatures</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    {data.threat_devices.map((d, i) => (
                      <div key={i} style={{
                        display: 'flex', alignItems: 'center', gap: 10, padding: '4px 8px',
                        borderRadius: 4, background: 'color-mix(in srgb, var(--aegis-danger) 5%, transparent)',
                        fontSize: 10,
                      }}>
                        <span style={{ fontFamily: 'monospace', color: 'var(--aegis-danger)', fontWeight: 600 }}>{d.bssid}</span>
                        <span style={{ color: 'var(--aegis-muted)' }}>{d.ssid || '—'}</span>
                        <span style={{ marginLeft: 'auto', color: 'var(--aegis-danger)', fontWeight: 600 }}>{d.tool}</span>
                        {d.authorized && <span style={{
                          padding: '1px 5px', borderRadius: 3, fontSize: 8, fontWeight: 700,
                          background: 'color-mix(in srgb, var(--aegis-danger) 20%, transparent)',
                          color: 'var(--aegis-danger)',
                        }}>AUTHORIZED</span>}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Distance map (top 20 farthest) */}
              {data.distance_map?.length > 0 && (
                <div style={cardP}>
                  <div style={PS.sectionTitle}>Distance Estimates (farthest first)</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                    {data.distance_map.slice(0, 20).map((d, i) => {
                      const maxDist = data.distance_map[0]?.dist_ft || 1
                      return (
                        <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '3px 0' }}>
                          <span style={{
                            fontSize: 9, fontFamily: 'monospace', width: 110, flexShrink: 0,
                            color: d.authorized ? 'var(--aegis-text)' : 'var(--aegis-warning)',
                          }}>{d.bssid}</span>
                          <span style={{
                            fontSize: 9, color: 'var(--aegis-muted)', width: 80, overflow: 'hidden',
                            textOverflow: 'ellipsis', whiteSpace: 'nowrap', flexShrink: 0,
                          }}>{d.ssid || '—'}</span>
                          <div style={{ flex: 1, height: 8, borderRadius: 4, background: 'var(--aegis-bg2)', overflow: 'hidden' }}>
                            <div style={{
                              height: '100%', borderRadius: 4,
                              width: `${maxDist > 0 ? (d.dist_ft / maxDist) * 100 : 0}%`,
                              background: d.authorized ? 'var(--aegis-accent)' : 'var(--aegis-warning)',
                            }} />
                          </div>
                          <span style={{
                            fontSize: 9, fontVariantNumeric: 'tabular-nums', width: 45, textAlign: 'right',
                            color: 'var(--aegis-text)', fontWeight: 600, flexShrink: 0,
                          }}>{Math.round(d.dist_ft)}ft</span>
                          <span style={{
                            fontSize: 9, fontVariantNumeric: 'tabular-nums', width: 40, textAlign: 'right',
                            color: 'var(--aegis-muted)', flexShrink: 0,
                          }}>{d.rssi_avg}dBm</span>
                        </div>
                      )
                    })}
                  </div>
                </div>
              )}

              {/* Top vendors */}
              {data.top_vendors?.length > 0 && (
                <div style={cardP}>
                  <div style={PS.sectionTitle}>Vendors</div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {data.top_vendors.map((v, i) => (
                      <span key={i} style={{
                        padding: '4px 10px', borderRadius: 12, fontSize: 10,
                        background: 'var(--aegis-bg2)', color: 'var(--aegis-text)',
                        border: '1px solid var(--aegis-border)',
                      }}>
                        {v.vendor} <span style={{ color: 'var(--aegis-muted)', fontWeight: 600 }}>({v.count})</span>
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}

function StatCard({ label, value, color }) {
  return (
    <div style={{
      background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)',
      borderRadius: 8, padding: '10px 12px', textAlign: 'center',
    }}>
      <div style={{ fontSize: 22, fontWeight: 800, color: color || 'var(--aegis-text)', lineHeight: 1, fontVariantNumeric: 'tabular-nums' }}>
        {value}
      </div>
      <div style={{ fontSize: 9, color: 'var(--aegis-muted)', marginTop: 3 }}>{label}</div>
    </div>
  )
}

function MiniStat({ label, value, color }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
      <span style={{ fontSize: 14, fontWeight: 800, color: color || 'var(--aegis-text)', fontVariantNumeric: 'tabular-nums' }}>{value}</span>
      <span style={{ fontSize: 9, color: 'var(--aegis-muted)' }}>{label}</span>
    </div>
  )
}
