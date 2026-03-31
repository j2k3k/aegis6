import { useState } from 'react'
import * as PS from '../panelStyles'

export function ReviewPhase({
  groups,
  selected,
  expandedGroups,
  threatFlags,
  postureSummary,
  totalSeen,
  channelData,
  onToggleGroup,
  onToggleDevice,
  onToggleExpand,
  onSelectAll,
  onClearAll,
}) {
  const stableCount = groups.reduce((a, g) => a + g.devices.length, 0)
  const [channelsOpen, setChannelsOpen] = useState(false)

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {/* Threat banner */}
      {threatFlags.length > 0 && (
        <div style={{
          display: 'flex', gap: 12, padding: '12px 16px', borderRadius: 8,
          border: '1px solid color-mix(in srgb, var(--aegis-danger) 40%, transparent)',
          background: 'color-mix(in srgb, var(--aegis-danger) 8%, transparent)',
        }}>
          <div style={{
            width: 32, height: 32, borderRadius: 6, flexShrink: 0,
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            background: 'color-mix(in srgb, var(--aegis-danger) 20%, transparent)',
            fontSize: 16, color: 'var(--aegis-danger)', fontWeight: 700,
          }}>!</div>
          <div>
            <div style={{ fontSize: 11, fontWeight: 700, color: 'var(--aegis-danger)', marginBottom: 2 }}>
              {threatFlags.length} device{threatFlags.length !== 1 ? 's' : ''} matched known attack tool signatures
            </div>
            <p style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5, margin: 0 }}>
              These devices have been deselected but you can still select them manually.
              OUI alone is not proof of malice (ESP32 is used in legitimate IoT).
            </p>
          </div>
        </div>
      )}

      {/* Posture summary cards */}
      {postureSummary && postureSummary.total_devices > 0 && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(90px, 1fr))', gap: 8 }}>
          {Object.entries(postureSummary.security_breakdown || {}).map(([sec, count]) => (
            <div key={sec} style={{
              ...PS.card, padding: '8px 10px', textAlign: 'center',
              borderColor: sec === 'OPEN' || sec === 'WEP' ? 'color-mix(in srgb, var(--aegis-danger) 30%, transparent)' : undefined,
            }}>
              <div style={{
                fontSize: 18, fontWeight: 800, lineHeight: 1,
                color: sec === 'OPEN' || sec === 'WEP' ? 'var(--aegis-danger)' : sec === 'WPA3-SAE' ? 'var(--aegis-success)' : 'var(--aegis-text)',
              }}>{count}</div>
              <div style={{ fontSize: 9, color: 'var(--aegis-muted)', marginTop: 2 }}>{sec}</div>
            </div>
          ))}
          {postureSummary.wifi6_count > 0 && (
            <div style={{ ...PS.card, padding: '8px 10px', textAlign: 'center' }}>
              <div style={{ fontSize: 18, fontWeight: 800, lineHeight: 1, color: 'var(--aegis-cyan)' }}>{postureSummary.wifi6_count}</div>
              <div style={{ fontSize: 9, color: 'var(--aegis-muted)', marginTop: 2 }}>WiFi 6</div>
            </div>
          )}
        </div>
      )}

      {/* Channel Environment — collapsible */}
      {channelData && channelData.channels && channelData.channels.length > 0 && (
        <div style={PS.card}>
          <div
            onClick={() => setChannelsOpen(o => !o)}
            style={{
              display: 'flex', alignItems: 'center', justifyContent: 'space-between',
              padding: '10px 14px', cursor: 'pointer', userSelect: 'none',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--aegis-text)' }}>
                Channel Environment
              </span>
              <span style={{
                fontSize: 9, fontWeight: 600, padding: '2px 6px', borderRadius: 4,
                background: 'color-mix(in srgb, var(--aegis-accent) 12%, transparent)',
                color: 'var(--aegis-accent)',
              }}>
                {channelData.channels.length} active
              </span>
            </div>
            <span style={{ fontSize: 12, color: 'var(--aegis-muted)' }}>
              {channelsOpen ? '▼' : '▶'}
            </span>
          </div>
          {channelsOpen && (
            <div style={{ borderTop: '1px solid var(--aegis-border)', padding: '8px 14px' }}>
              {['2.4GHz', '5GHz', '6GHz'].map(band => {
                const chans = channelData.channels.filter(c => c.band === band)
                if (chans.length === 0) return null
                const maxCount = Math.max(...chans.map(c => c.ap_count), 1)
                return (
                  <div key={band} style={{ marginBottom: 10 }}>
                    <div style={{
                      fontSize: 10, fontWeight: 700, color: 'var(--aegis-muted)',
                      textTransform: 'uppercase', letterSpacing: '0.5px', marginBottom: 4,
                    }}>{band} — {chans.length} ch</div>
                    {chans.map(ch => (
                      <div key={ch.channel} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 3 }}>
                        <span style={{
                          fontSize: 10, fontWeight: 600, width: 32, textAlign: 'right',
                          color: 'var(--aegis-text)', fontVariantNumeric: 'tabular-nums',
                        }}>ch{ch.channel}</span>
                        <div style={{ flex: 1, height: 10, borderRadius: 3, background: 'var(--aegis-bg2)', overflow: 'hidden' }}>
                          <div style={{
                            height: '100%', borderRadius: 3,
                            width: `${(ch.ap_count / maxCount) * 100}%`,
                            background: band === '6GHz' ? 'var(--aegis-cyan)' : band === '5GHz' ? 'var(--aegis-accent)' : 'var(--aegis-success)',
                          }} />
                        </div>
                        <span style={{ fontSize: 10, color: 'var(--aegis-muted)', width: 18, textAlign: 'right', fontVariantNumeric: 'tabular-nums' }}>
                          {ch.ap_count}
                        </span>
                      </div>
                    ))}
                  </div>
                )
              })}
              {channelData.configured && (
                <div style={{ fontSize: 9, color: 'var(--aegis-muted)', marginTop: 4 }}>
                  Monitoring: 2.4GHz [{channelData.configured.channels_2g?.join(', ')}]
                  {channelData.configured.channels_5g?.length > 0 && `, 5GHz [${channelData.configured.channels_5g.length} ch]`}
                  {channelData.configured.enable_6g && channelData.configured.channels_6g?.length > 0 && `, 6GHz [${channelData.configured.channels_6g.length} ch]`}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Header + controls */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <div style={{ fontSize: 13, fontWeight: 700, color: 'var(--aegis-text)' }}>
            {stableCount} access point{stableCount !== 1 ? 's' : ''} discovered
          </div>
          <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 2 }}>
            {totalSeen} total seen — {stableCount} stable enough to authorize
          </div>
        </div>
        <div style={{
          padding: '4px 10px', borderRadius: 12,
          background: selected.size > 0 ? 'color-mix(in srgb, var(--aegis-accent) 15%, transparent)' : 'var(--aegis-bg)',
          color: selected.size > 0 ? 'var(--aegis-accent)' : 'var(--aegis-muted)',
          fontSize: 11, fontWeight: 600,
        }}>{selected.size} selected</div>
      </div>

      {groups.length > 0 && (
        <div style={{ display: 'flex', gap: 8, fontSize: 10 }}>
          <button onClick={onSelectAll} style={{ ...PS.btnGhost, padding: '4px 10px', fontSize: 10 }}>Select All</button>
          <button onClick={onClearAll} style={{ ...PS.btnGhost, padding: '4px 10px', fontSize: 10 }}>Clear All</button>
        </div>
      )}

      {groups.length === 0 ? (
        <div style={{ textAlign: 'center', padding: '40px 0' }}>
          <div style={{ fontSize: 28, marginBottom: 8 }}>0</div>
          <div style={{ fontSize: 12, color: 'var(--aegis-muted)', marginBottom: 4 }}>
            No stable access points found
          </div>
          <div style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.6, maxWidth: 320, margin: '0 auto' }}>
            {totalSeen > 0
              ? `${totalSeen} device${totalSeen !== 1 ? 's were' : ' was'} seen but didn't meet the stability threshold. Try a longer scan duration.`
              : 'No beacons were captured. Check that the adapter is in monitor mode and positioned near your infrastructure.'}
          </div>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {groups.map((group, gi) => {
            const groupBssids = group.devices.map(d => d.bssid)
            const allChecked = groupBssids.every(b => selected.has(b))
            const someChecked = groupBssids.some(b => selected.has(b))
            const expanded = expandedGroups.has(gi)
            const isThreat = !!group.threat_level
            const threatBorder = group.threat_level === 'critical' ? 'var(--aegis-danger)' :
                                 group.threat_level === 'warning' ? 'var(--aegis-warning)' : undefined
            return (
              <div key={gi} style={{ ...PS.card, borderColor: threatBorder || undefined }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 14px', cursor: 'pointer' }}
                     onClick={() => onToggleGroup(group)}>
                  <input type="checkbox" checked={allChecked}
                         ref={el => { if (el) el.indeterminate = someChecked && !allChecked }}
                         onChange={() => onToggleGroup(group)}
                         style={{ cursor: 'pointer', accentColor: isThreat ? 'var(--aegis-danger)' : 'var(--aegis-accent)', width: 16, height: 16 }}
                         onClick={e => e.stopPropagation()} />
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span style={{ fontSize: 12, fontWeight: 700, color: isThreat ? threatBorder : 'var(--aegis-text)' }}>
                        {group.ssid || '<Hidden SSID>'}
                      </span>
                      <span style={{
                        fontSize: 9, fontWeight: 600, padding: '2px 6px', borderRadius: 4,
                        background: `color-mix(in srgb, ${isThreat ? threatBorder : 'var(--aegis-accent)'} 12%, transparent)`,
                        color: isThreat ? threatBorder : 'var(--aegis-accent)',
                      }}>{group.devices.length} AP{group.devices.length !== 1 ? 's' : ''}</span>
                      {isThreat && (
                        <span style={{
                          fontSize: 9, fontWeight: 700, padding: '2px 6px', borderRadius: 4,
                          background: 'color-mix(in srgb, var(--aegis-danger) 20%, transparent)',
                          color: 'var(--aegis-danger)', textTransform: 'uppercase',
                        }}>{group.threat_level}</span>
                      )}
                    </div>
                    <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 2 }}>
                      {group.wpa3_count > 0 && `${group.wpa3_count} WPA3 · `}
                      {group.security_types?.join(', ')}
                      {group.distance_estimate && ` · ~${group.distance_estimate}m`}
                    </div>
                  </div>
                  <button
                    onClick={e => { e.stopPropagation(); onToggleExpand(gi) }}
                    style={{ background: 'none', border: 'none', cursor: 'pointer', padding: '4px', color: 'var(--aegis-muted)', fontSize: 12 }}
                  >
                    {expanded ? '▼' : '▶'}
                  </button>
                </div>

                {expanded && group.devices.length > 0 && (
                  <div style={{ padding: '8px 14px', borderTop: '1px solid var(--aegis-border)' }}>
                    {group.devices.map((dev, di) => {
                      const devSelected = selected.has(dev.bssid)
                      return (
                        <div key={dev.bssid} style={{
                          display: 'flex', alignItems: 'center', gap: 8,
                          padding: '6px 0', borderBottom: di < group.devices.length - 1 ? '1px solid var(--aegis-border)' : undefined,
                        }}>
                          <input
                            type="checkbox"
                            checked={devSelected}
                            onChange={() => onToggleDevice(dev.bssid)}
                            style={{ cursor: 'pointer', accentColor: isThreat ? 'var(--aegis-danger)' : 'var(--aegis-accent)', width: 14, height: 14 }}
                            onClick={e => e.stopPropagation()}
                          />
                          <div style={{ flex: 1, minWidth: 0 }}>
                            <div style={{ fontSize: 10, fontWeight: 600, color: 'var(--aegis-text)', fontFamily: 'monospace' }}>
                              {dev.bssid}
                            </div>
                            <div style={{ fontSize: 9, color: 'var(--aegis-muted)', marginTop: 1 }}>
                              {dev.vendor || 'Unknown vendor'}
                              {dev.signal_strength && ` · ${dev.signal_strength} dBm`}
                            </div>
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
