import { useState, useEffect, useCallback, useRef } from 'react'
import { IconX } from './Icons'
import { apiFetch } from '../hooks/useApi'
import { DeviceClassIcon } from './DevicePanel/DeviceTableUtils'
import * as PS from './panelStyles'

/**
 * OUI Classification & Stats Panel — Sprint 1
 * Shows vendor distribution, device class breakdown, custom OUI tags,
 * and new vendor alerts.
 */

const cardP = { ...PS.card, padding: '12px 16px' }

const CLASS_COLORS = {
  'ap':             'var(--aegis-accent)',
  'client':         'var(--aegis-cyan)',
  'mobile':         'var(--aegis-success)',
  'iot':            'var(--aegis-warning)',
  'infrastructure': 'var(--aegis-muted)',
  'attack-tool':    'var(--aegis-danger)',
  'unknown':        'var(--aegis-border)',
}

const TAG_COLORS = {
  trusted:    { bg: 'color-mix(in srgb, var(--aegis-success) 12%, transparent)', fg: 'var(--aegis-success)', border: 'color-mix(in srgb, var(--aegis-success) 30%, transparent)' },
  suspicious: { bg: 'color-mix(in srgb, var(--aegis-warning) 12%, transparent)', fg: 'var(--aegis-warning)', border: 'color-mix(in srgb, var(--aegis-warning) 30%, transparent)' },
  banned:     { bg: 'color-mix(in srgb, var(--aegis-danger) 12%, transparent)',  fg: 'var(--aegis-danger)',  border: 'color-mix(in srgb, var(--aegis-danger) 30%, transparent)' },
}

export function OuiStatsPanel({ onClose }) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [tab, setTab] = useState('overview') // overview | vendors | tags
  const [tagForm, setTagForm] = useState({ prefix: '', tag: 'suspicious', note: '' })
  const [tagMsg, setTagMsg] = useState('')
  const [tagMsgType, setTagMsgType] = useState('success')
  const tagMsgTimerRef = useRef(null)

  const showTagMessage = (text, type = 'success', duration = 3000) => {
    if (tagMsgTimerRef.current) clearTimeout(tagMsgTimerRef.current)
    setTagMsg(text)
    setTagMsgType(type)
    tagMsgTimerRef.current = setTimeout(() => setTagMsg(''), duration)
  }

  const refresh = useCallback(async () => {
    setLoading(true)
    const d = await apiFetch('/api/oui/stats')
    if (d) setData(d)
    setLoading(false)
  }, [])

  useEffect(() => { refresh() }, [refresh])

  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', handler)
    return () => {
      window.removeEventListener('keydown', handler)
      if (tagMsgTimerRef.current) clearTimeout(tagMsgTimerRef.current)
    }
  }, [onClose])

  const handleTagSubmit = async () => {
    if (!tagForm.prefix) return
    const res = await apiFetch('/api/oui/tag', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(tagForm),
    }, { confirm: true, allowHttpError: true })
    if (res?.error) {
      showTagMessage(res.error, 'error')
    } else if (res?.status === 'tagged') {
      showTagMessage(`Tagged ${tagForm.prefix} as ${tagForm.tag}`)
      setTagForm({ prefix: '', tag: 'suspicious', note: '' })
      refresh()
    } else {
      showTagMessage('Failed to tag OUI', 'error')
    }
  }

  const handleTagRemove = async (prefix) => {
    const res = await apiFetch('/api/oui/tag/remove', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prefix }),
    }, { confirm: true, allowHttpError: true })
    if (res?.error) {
      showTagMessage(res.error, 'error')
      return
    }
    showTagMessage(`Removed tag for ${prefix}`)
    refresh()
  }

  return (
    <div style={PS.overlay} onClick={onClose}>
      <div style={PS.modal(820)} onClick={e => e.stopPropagation()}>
        {/* Header */}
        <div style={{
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
          padding: '16px 24px', borderBottom: '1px solid var(--aegis-border)',
        }}>
          <div>
            <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: 0 }}>
              OUI Classification
            </h2>
            <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 2 }}>
              Device taxonomy, vendor analysis & custom tagging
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

        {/* Tabs */}
        <div style={{
          display: 'flex', gap: 0, borderBottom: '1px solid var(--aegis-border)',
          padding: '0 24px',
        }}>
          {[['overview', 'Overview'], ['vendors', 'Vendors'], ['tags', 'Tags']].map(([k, label]) => (
            <button key={k} onClick={() => setTab(k)} style={{
              background: 'none', border: 'none', borderBottom: tab === k ? '2px solid var(--aegis-accent)' : '2px solid transparent',
              padding: '10px 16px', fontSize: 11, fontWeight: tab === k ? 700 : 500,
              color: tab === k ? 'var(--aegis-text)' : 'var(--aegis-muted)',
              cursor: 'pointer', transition: 'all 0.15s',
            }}>{label}</button>
          ))}
        </div>

        {/* Body */}
        <div style={{ flex: 1, overflow: 'auto', padding: 20, display: 'flex', flexDirection: 'column', gap: 16 }}>
          {loading && !data && (
            <div style={{ textAlign: 'center', padding: '40px 0', color: 'var(--aegis-muted)', fontSize: 12 }}>
              Analyzing OUI data...
            </div>
          )}

          {data && tab === 'overview' && (
            <>
              {/* Stats row */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 8 }}>
                <StatBox label="Total Devices" value={data.total_devices} />
                <StatBox label="Unique Vendors" value={data.vendor_distribution?.length || 0} color="var(--aegis-accent)" />
                <StatBox label="Randomized MACs" value={data.randomized_count} color="var(--aegis-warning)" />
                <StatBox label="Tagged OUIs" value={data.tagged_ouis?.length || 0} color="var(--aegis-cyan)" />
              </div>

              {/* Device class distribution */}
              <div style={cardP}>
                <div style={PS.sectionTitle}>Device Classes</div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {Object.entries(data.class_distribution || {})
                    .sort((a, b) => b[1] - a[1])
                    .map(([cls, count]) => {
                      const pct = data.total_devices > 0 ? (count / data.total_devices) * 100 : 0
                      return (
                        <div key={cls} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span style={{ width: 18, display: 'flex', justifyContent: 'center' }}><DeviceClassIcon cls={cls} color={CLASS_COLORS[cls] || 'var(--aegis-muted)'} size={14} /></span>
                          <span style={{
                            fontSize: 10, fontWeight: 600, width: 90, textAlign: 'right',
                            color: CLASS_COLORS[cls] || 'var(--aegis-text)',
                          }}>{cls}</span>
                          <div style={{ flex: 1, height: 16, borderRadius: 4, background: 'var(--aegis-bg2)', overflow: 'hidden' }}>
                            <div style={{
                              height: '100%', borderRadius: 4, transition: 'width 0.3s',
                              width: `${pct}%`,
                              background: CLASS_COLORS[cls] || 'var(--aegis-accent)',
                            }} />
                          </div>
                          <span style={{
                            fontSize: 10, fontWeight: 600, width: 30, textAlign: 'right',
                            color: 'var(--aegis-muted)', fontVariantNumeric: 'tabular-nums',
                          }}>{count}</span>
                          <span style={{
                            fontSize: 9, width: 35, textAlign: 'right',
                            color: 'var(--aegis-muted)', fontVariantNumeric: 'tabular-nums',
                          }}>{pct.toFixed(0)}%</span>
                        </div>
                      )
                    })}
                </div>
              </div>

              {/* New vendors alert */}
              {data.new_vendors?.length > 0 && (
                <div style={{ ...cardP, borderColor: 'color-mix(in srgb, var(--aegis-warning) 30%, transparent)' }}>
                  <div style={{ ...PS.sectionTitle, color: 'var(--aegis-warning)' }}>
                    New Vendors (last 5 min)
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    {data.new_vendors.map((v, i) => (
                      <div key={i} style={{
                        display: 'flex', alignItems: 'center', gap: 8, padding: '4px 8px',
                        borderRadius: 4, background: 'color-mix(in srgb, var(--aegis-warning) 5%, transparent)',
                        fontSize: 10,
                      }}>
                        <span style={{ fontFamily: 'monospace', color: 'var(--aegis-warning)', fontWeight: 600 }}>
                          {v.mac}
                        </span>
                        <span style={{ color: 'var(--aegis-text)' }}>{v.vendor}</span>
                        <span style={{
                          marginLeft: 'auto', padding: '1px 6px', borderRadius: 3, fontSize: 8,
                          fontWeight: 700, background: CLASS_COLORS[v.device_class] || 'var(--aegis-bg2)',
                          color: '#fff', opacity: 0.9,
                        }}>{v.device_class}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}

          {data && tab === 'vendors' && (
            <div style={cardP}>
              <div style={PS.sectionTitle}>
                Vendor Distribution ({data.vendor_distribution?.length || 0} vendors)
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 2, maxHeight: 500, overflow: 'auto' }}>
                {(data.vendor_distribution || []).map((v, i) => (
                  <div key={i} style={{
                    display: 'flex', alignItems: 'center', gap: 8, padding: '5px 8px',
                    borderRadius: 4,
                    background: i % 2 === 0 ? 'transparent' : 'var(--aegis-bg2)',
                    fontSize: 10,
                  }}>
                    <span style={{ width: 14, display: 'flex', justifyContent: 'center' }}>
                      <DeviceClassIcon cls={v.device_class} color={CLASS_COLORS[v.device_class] || 'var(--aegis-muted)'} size={12} />
                    </span>
                    <span style={{
                      flex: 1, color: 'var(--aegis-text)', fontWeight: 500,
                      overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                    }}>{v.vendor}</span>
                    <span style={{
                      padding: '1px 6px', borderRadius: 3, fontSize: 8, fontWeight: 600,
                      color: CLASS_COLORS[v.device_class] || 'var(--aegis-muted)',
                      background: 'var(--aegis-bg)',
                      border: `1px solid ${CLASS_COLORS[v.device_class] || 'var(--aegis-border)'}`,
                    }}>{v.device_class}</span>
                    <span style={{
                      fontFamily: 'monospace', fontSize: 9, color: 'var(--aegis-muted)',
                      width: 60, textAlign: 'right',
                    }}>
                      {v.oui_prefixes?.slice(0, 2).join(', ')}
                    </span>
                    <span style={{
                      fontWeight: 700, width: 28, textAlign: 'right',
                      color: 'var(--aegis-text)', fontVariantNumeric: 'tabular-nums',
                    }}>{v.count}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {data && tab === 'tags' && (
            <>
              {/* Add tag form */}
              <div style={cardP}>
                <div style={PS.sectionTitle}>Tag OUI Prefix</div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end' }}>
                  <div style={{ flex: 1 }}>
                    <label style={{ fontSize: 9, color: 'var(--aegis-muted)', display: 'block', marginBottom: 2 }}>OUI Prefix</label>
                    <input
                      value={tagForm.prefix}
                      onChange={e => setTagForm(f => ({ ...f, prefix: e.target.value }))}
                      placeholder="AA:BB:CC"
                      style={{
                        width: '100%', background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)',
                        borderRadius: 4, padding: '6px 8px', fontSize: 11, color: 'var(--aegis-text)',
                        fontFamily: 'monospace',
                      }}
                    />
                  </div>
                  <div>
                    <label style={{ fontSize: 9, color: 'var(--aegis-muted)', display: 'block', marginBottom: 2 }}>Tag</label>
                    <select
                      value={tagForm.tag}
                      onChange={e => setTagForm(f => ({ ...f, tag: e.target.value }))}
                      style={{
                        background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)',
                        borderRadius: 4, padding: '6px 8px', fontSize: 11, color: 'var(--aegis-text)',
                      }}
                    >
                      <option value="trusted">Trusted</option>
                      <option value="suspicious">Suspicious</option>
                      <option value="banned">Banned</option>
                    </select>
                  </div>
                  <div style={{ flex: 1 }}>
                    <label style={{ fontSize: 9, color: 'var(--aegis-muted)', display: 'block', marginBottom: 2 }}>Note</label>
                    <input
                      value={tagForm.note}
                      onChange={e => setTagForm(f => ({ ...f, note: e.target.value }))}
                      placeholder="Optional note"
                      style={{
                        width: '100%', background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)',
                        borderRadius: 4, padding: '6px 8px', fontSize: 11, color: 'var(--aegis-text)',
                      }}
                    />
                  </div>
                  <button onClick={handleTagSubmit} style={{
                    ...PS.btnPrimary, padding: '6px 14px', fontSize: 10,
                  }}>Tag</button>
                </div>
                {tagMsg && (
                  <div style={{
                    fontSize: 10,
                    color: tagMsgType === 'error' ? 'var(--aegis-danger)' : 'var(--aegis-success)',
                    marginTop: 6,
                  }}>
                    {tagMsg}
                  </div>
                )}
              </div>

              {/* Current tags */}
              <div style={cardP}>
                <div style={PS.sectionTitle}>
                  Active Tags ({data.tagged_ouis?.length || 0})
                </div>
                {(!data.tagged_ouis || data.tagged_ouis.length === 0) ? (
                  <div style={{ fontSize: 11, color: 'var(--aegis-muted)', padding: '12px 0' }}>
                    No custom OUI tags defined. Tag OUI prefixes above to classify vendors as trusted, suspicious, or banned.
                  </div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    {data.tagged_ouis.map((t, i) => {
                      const tc = TAG_COLORS[t.tag] || TAG_COLORS.suspicious
                      return (
                        <div key={i} style={{
                          display: 'flex', alignItems: 'center', gap: 8, padding: '6px 10px',
                          borderRadius: 6, background: tc.bg, border: `1px solid ${tc.border}`,
                          fontSize: 10,
                        }}>
                          <span style={{ fontFamily: 'monospace', fontWeight: 700, color: tc.fg }}>
                            {t.prefix}
                          </span>
                          <span style={{ color: 'var(--aegis-text)' }}>{t.vendor}</span>
                          <span style={{
                            padding: '1px 6px', borderRadius: 3, fontSize: 8, fontWeight: 700,
                            color: tc.fg, background: 'var(--aegis-bg)',
                            border: `1px solid ${tc.border}`, textTransform: 'uppercase',
                          }}>{t.tag}</span>
                          {t.note && (
                            <span style={{ color: 'var(--aegis-muted)', fontStyle: 'italic' }}>
                              {t.note}
                            </span>
                          )}
                          <button onClick={() => handleTagRemove(t.prefix)} style={{
                            marginLeft: 'auto', background: 'none', border: '1px solid var(--aegis-border)',
                            borderRadius: 4, padding: '2px 8px', fontSize: 9, color: 'var(--aegis-muted)',
                            cursor: 'pointer',
                          }}>Remove</button>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  )
}

function StatBox({ label, value, color }) {
  return (
    <div style={{
      background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)',
      borderRadius: 8, padding: '10px 12px', textAlign: 'center',
    }}>
      <div style={{
        fontSize: 22, fontWeight: 800, lineHeight: 1, fontVariantNumeric: 'tabular-nums',
        color: color || 'var(--aegis-text)',
      }}>{value}</div>
      <div style={{ fontSize: 9, color: 'var(--aegis-muted)', marginTop: 3 }}>{label}</div>
    </div>
  )
}
