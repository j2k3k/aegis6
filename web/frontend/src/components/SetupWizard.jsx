import { useState, useEffect, useRef } from 'react'
import { showToast } from './ActionToast'
import { apiFetch } from '../hooks/useApi'
import * as PS from './panelStyles'

/**
 * Unified Setup Wizard — full first-run experience.
 *
 * Phases:
 *   0. HARDWARE    — detect WiFi/BLE/GPS, auto-configure
 *   1. OUI         — download vendor database
 *   2. ENVIRONMENT — pick deployment context (secure facility, corporate, etc)
 *   3. CHANNELS    — show channel activity, pick monitoring channels
 *   4. SCAN_INTRO  — explain infrastructure learning, pick duration
 *   5. SCANNING    — live scan with animated feedback
 *   6. REVIEW      — grouped results with approve/reject + distance + threats
 *   7. DONE        — summary + save as mission
 *
 * NOTHING is auto-authorized. User must explicitly approve each group.
 */

const STEPS = ['Hardware', 'OUI', 'Profile', 'Channels', 'Scan', 'Review', 'Done']
const PHASE = { HARDWARE: 0, OUI: 1, ENVIRONMENT: 2, CHANNELS: 3, SCAN_INTRO: 4, SCANNING: 5, REVIEW: 6, DONE: 7 }
// Map phases to step indicator index (SCAN_INTRO and SCANNING both map to "Scan")
const phaseToStep = (p) => p <= 2 ? p : p === 3 ? 3 : p <= 5 ? 4 : p === 6 ? 5 : 6

// ── Environment presets (must match backend _ENVIRONMENT_PRESETS keys) ──
const ENV_PROFILES = [
  { key: 'secure_facility', label: 'Secure Facility', icon: '🔒',
    desc: 'Zero tolerance. Alert on everything. May have OT/ICS equipment or existing WIDS sensors — verify Espressif devices before classifying as threats.' },
  { key: 'corporate', label: 'Corporate Office', icon: '🏢',
    desc: 'Balanced thresholds for typical enterprise WiFi. Good default for most deployments.' },
  { key: 'conference', label: 'Conference / Event', icon: '📡',
    desc: 'High noise expected — many APs, clients, and transient devices. Raised thresholds to reduce alert fatigue.' },
  { key: 'field_ops', label: 'Field Operations', icon: '🎯',
    desc: 'Tactical / mobile. Aggressive detection with short cooldowns for rapid response.' },
  { key: 'home_lab', label: 'Home Lab', icon: '🧪',
    desc: 'Development and testing. Relaxed thresholds, longer cooldowns.' },
]

// ── Local style extensions ──────────────────────────────────────
const S = {
  statusRow: {
    display: 'flex', alignItems: 'center', gap: 10,
    padding: '10px 14px',
  },
}

export function SetupWizard({ onClose, onComplete }) {
  const [phase, setPhase] = useState(PHASE.HARDWARE)

  // ── Hardware state ──
  const [hwDetected, setHwDetected] = useState(null)
  const [hwLoading, setHwLoading] = useState(false)
  const [hwConfigured, setHwConfigured] = useState(false)
  const [hwMsg, setHwMsg] = useState('')

  // ── OUI state ──
  const [ouiStatus, setOuiStatus] = useState(null)
  const [ouiDownloading, setOuiDownloading] = useState(false)

  // ── Environment profile state ──
  const [envProfile, setEnvProfile] = useState('corporate')
  const [envApplying, setEnvApplying] = useState(false)
  const [envApplied, setEnvApplied] = useState(false)

  // ── Channel survey state ──
  const [channelData, setChannelData] = useState(null)
  const [channelLoading, setChannelLoading] = useState(false)

  // ── Infrastructure scan state ──
  const [duration, setDuration] = useState(120)
  const [progress, setProgress] = useState({ elapsed: 0, devices_found: 0 })
  const [groups, setGroups] = useState([])
  const [totalSeen, setTotalSeen] = useState(0)
  const [selected, setSelected] = useState(new Set())
  const [approving, setApproving] = useState(false)
  const [expandedGroups, setExpandedGroups] = useState(new Set())
  const [threatFlags, setThreatFlags] = useState([])
  const [postureSummary, setPostureSummary] = useState(null)
  const pollRef = useRef(null)

  // ── Save as mission state ──
  const [missionName, setMissionName] = useState('')
  const [missionSaving, setMissionSaving] = useState(false)
  const [missionSaved, setMissionSaved] = useState(false)

  // ── Auto-detect hardware on mount ──
  useEffect(() => { detectHardware() }, [])

  const detectHardware = async () => {
    setHwLoading(true)
    setHwMsg('')
    const data = await apiFetch('/api/setup/detect')
    if (data) setHwDetected(data)
    else setHwMsg('Hardware detection failed')
    setHwLoading(false)
  }

  const autoConfigureHw = async () => {
    setHwLoading(true)
    setHwMsg('Configuring hardware...')
    const data = await apiFetch('/api/hardware/auto_setup', { method: 'POST' }, { retries: 1 })
    if (data) {
      setHwMsg(data.message || 'Hardware configured')
      setHwConfigured(true)
    } else {
      setHwMsg('Auto-configure failed')
    }
    setHwLoading(false)
  }

  // ── OUI ──
  const checkOui = async () => {
    const data = await apiFetch('/api/system/oui/status')
    if (data) setOuiStatus(data)
  }

  useEffect(() => { if (phase === PHASE.OUI) checkOui() }, [phase])

  const downloadOui = async () => {
    setOuiDownloading(true)
    const data = await apiFetch('/api/system/oui/download', { method: 'POST' }, { retries: 1 })
    if (data?.status === 'ok') {
      showToast(data.message || 'OUI database downloaded')
      await checkOui()
    } else {
      showToast('OUI download failed', 'error')
    }
    setOuiDownloading(false)
  }

  // ── Environment profile ──
  const applyEnvironment = async () => {
    setEnvApplying(true)
    const data = await apiFetch('/api/infrastructure/environment', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ profile: envProfile }),
    })
    if (data?.status === 'ok') {
      setEnvApplied(true)
      showToast(`${envProfile.replace('_', ' ')} profile applied`)
    } else {
      showToast(data?.error || 'Failed to apply profile', 'error')
    }
    setEnvApplying(false)
  }

  // ── Channel survey ──
  const loadChannels = async () => {
    setChannelLoading(true)
    const data = await apiFetch('/api/infrastructure/channels')
    if (data) setChannelData(data)
    setChannelLoading(false)
  }

  useEffect(() => { if (phase === PHASE.CHANNELS) loadChannels() }, [phase])

  // ── Infrastructure scan polling ──
  useEffect(() => {
    if (phase !== PHASE.SCANNING) return
    const poll = async () => {
      const data = await apiFetch('/api/infrastructure/learn/status')
      if (!data) return
      setProgress(data)
      if (data.duration) setDuration(data.duration)
      if (!data.active) {
        clearInterval(pollRef.current)
        await fetchResults()
      }
    }
    pollRef.current = setInterval(poll, 1000)
    poll()
    return () => clearInterval(pollRef.current)
  }, [phase])

  const startLearning = async () => {
    const data = await apiFetch('/api/infrastructure/learn/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ duration }),
    })
    if (data?.status === 'learning') {
      setPhase(PHASE.SCANNING)
    } else {
      showToast(data?.error || 'Failed to start scan', 'error')
    }
  }

  const stopEarly = async () => {
    clearInterval(pollRef.current)
    await apiFetch('/api/infrastructure/learn/stop', { method: 'POST' })
    await fetchResults()
  }

  const fetchResults = async () => {
    const data = await apiFetch('/api/infrastructure/learn/results')
    if (data) {
      setGroups(data.groups || [])
      setTotalSeen(data.total_seen || 0)
      setThreatFlags(data.threat_flags || [])
      setPostureSummary(data.posture_summary || null)
      // Pre-select all EXCEPT devices flagged as threats
      const flaggedBssids = new Set((data.threat_flags || []).map(f => f.bssid))
      const safeBssids = new Set()
      for (const g of (data.groups || [])) {
        for (const d of g.devices) {
          if (!flaggedBssids.has(d.bssid)) safeBssids.add(d.bssid)
        }
      }
      setSelected(safeBssids)
      setExpandedGroups(new Set(data.groups?.map((_, i) => i) || []))
      setPhase(PHASE.REVIEW)
    }
  }

  const toggleGroup = (group) => {
    const bssids = group.devices.map(d => d.bssid)
    const allSelected = bssids.every(b => selected.has(b))
    setSelected(prev => {
      const next = new Set(prev)
      bssids.forEach(b => allSelected ? next.delete(b) : next.add(b))
      return next
    })
  }

  const toggleDevice = (bssid) => {
    setSelected(prev => {
      const next = new Set(prev)
      next.has(bssid) ? next.delete(bssid) : next.add(bssid)
      return next
    })
  }

  const toggleExpand = (idx) => {
    setExpandedGroups(prev => {
      const next = new Set(prev)
      next.has(idx) ? next.delete(idx) : next.add(idx)
      return next
    })
  }

  const approveSelected = async () => {
    if (selected.size === 0) return showToast('No devices selected', 'error')
    setApproving(true)
    const data = await apiFetch('/api/infrastructure/approve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bssids: [...selected] }),
    })
    if (data) {
      showToast(`Authorized ${data.approved} device${data.approved !== 1 ? 's' : ''}`)
    } else {
      showToast('Approval failed', 'error')
    }
    setApproving(false)
    await apiFetch('/api/setup/complete', { method: 'POST' })
    await apiFetch('/api/infrastructure/complete-setup', { method: 'POST' })
    setPhase(PHASE.DONE)
    onComplete?.()
  }

  const skipSetup = () => onClose()

  const finishDone = async () => {
    await apiFetch('/api/setup/complete', { method: 'POST' })
    await apiFetch('/api/infrastructure/complete-setup', { method: 'POST' })
    onClose()
  }

  const saveMission = async () => {
    if (!missionName.trim()) return
    setMissionSaving(true)
    const data = await apiFetch('/api/infrastructure/save-mission', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: missionName.trim(), description: `Setup wizard — ${envProfile} profile` }),
    })
    if (data?.status === 'ok') {
      setMissionSaved(true)
      showToast(`Mission "${missionName}" saved`)
    } else {
      showToast(data?.error || 'Failed to save mission', 'error')
    }
    setMissionSaving(false)
  }

  // Escape to close (except during scan)
  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape' && phase !== PHASE.SCANNING) onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose, phase])

  const pct = duration > 0 ? Math.min(100, (progress.elapsed / duration) * 100) : 0
  const stableCount = groups.reduce((a, g) => a + g.devices.length, 0)
  const stepIdx = phaseToStep(phase)

  const wifiCount = Array.isArray(hwDetected?.wifi) ? hwDetected.wifi.length : 0
  const bleCount = Array.isArray(hwDetected?.ble) ? hwDetected.ble.length : 0
  const gpsFound = hwDetected?.gps?.found

  return (
    <div style={PS.overlay}
         onClick={phase !== PHASE.SCANNING ? onClose : undefined}
         role="dialog" aria-modal="true" aria-label="Aegis-6 Setup">
      <div style={PS.modal(680)} onClick={e => e.stopPropagation()}>

        {/* ── Step indicator ── */}
        <div style={{
          display: 'flex', alignItems: 'center', gap: 0,
          padding: '16px 20px 12px', borderBottom: '1px solid var(--aegis-border)',
          overflowX: 'auto',
        }}>
          {STEPS.map((label, i) => (
            <div key={i} style={{ display: 'flex', alignItems: 'center', flex: i < STEPS.length - 1 ? 1 : 'none' }}>
              <div style={{
                display: 'flex', alignItems: 'center', gap: 6,
                opacity: i <= stepIdx ? 1 : 0.35,
              }}>
                <div style={{
                  width: 22, height: 22, borderRadius: '50%',
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  fontSize: 10, fontWeight: 700,
                  background: i < stepIdx ? 'var(--aegis-success)' : i === stepIdx ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                  color: i <= stepIdx ? '#fff' : 'var(--aegis-muted)',
                  border: i > stepIdx ? '1px solid var(--aegis-border)' : 'none',
                  transition: 'all 0.3s', flexShrink: 0,
                }}>
                  {i < stepIdx ? '✓' : i + 1}
                </div>
                <span style={{
                  fontSize: 10, fontWeight: i === stepIdx ? 600 : 400,
                  color: i === stepIdx ? 'var(--aegis-text)' : 'var(--aegis-muted)',
                  whiteSpace: 'nowrap',
                }}>{label}</span>
              </div>
              {i < STEPS.length - 1 && (
                <div style={{
                  flex: 1, height: 1, margin: '0 8px',
                  background: i < stepIdx ? 'var(--aegis-success)' : 'var(--aegis-border)',
                  transition: 'background 0.3s', minWidth: 8,
                }} />
              )}
            </div>
          ))}
        </div>

        {/* ── Content area ── */}
        <div style={{ flex: 1, overflow: 'auto', padding: 24 }}>

          {/* ═══ HARDWARE ═══ */}
          {phase === PHASE.HARDWARE && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div style={{ textAlign: 'center', padding: '4px 0' }}>
                <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
                  Hardware Detection
                </h2>
                <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5 }}>
                  Scanning for WiFi adapters, BLE interfaces, and GPS receivers.
                </p>
              </div>
              {hwLoading && !hwDetected && (
                <div style={{ textAlign: 'center', padding: '20px 0', color: 'var(--aegis-muted)', fontSize: 12 }}>
                  Detecting hardware...
                </div>
              )}
              {hwDetected && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <HwRow label="WiFi Adapters" count={wifiCount}
                         detail={hwDetected.wifi?.map(w => w.interface || w.name).join(', ')} ok={wifiCount > 0} />
                  <HwRow label="BLE Interfaces" count={bleCount}
                         detail={hwDetected.ble?.map(b => b.interface || b.name).join(', ')} ok={bleCount > 0} />
                  <HwRow label="GPS Receiver" count={gpsFound ? 1 : 0}
                         detail={gpsFound ? (hwDetected.gps.device || 'Detected') : 'Not found'} ok={gpsFound} />
                </div>
              )}
              {hwMsg && (
                <div style={{
                  padding: '8px 14px', borderRadius: 6, fontSize: 11,
                  background: hwConfigured ? 'color-mix(in srgb, var(--aegis-success) 10%, transparent)' : 'var(--aegis-bg)',
                  color: hwConfigured ? 'var(--aegis-success)' : 'var(--aegis-text)',
                  border: `1px solid ${hwConfigured ? 'var(--aegis-success)' : 'var(--aegis-border)'}`,
                }}>{hwMsg}</div>
              )}
            </div>
          )}

          {/* ═══ OUI ═══ */}
          {phase === PHASE.OUI && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div style={{ textAlign: 'center', padding: '4px 0' }}>
                <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>Vendor Database</h2>
                <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5 }}>
                  The IEEE OUI database maps MAC addresses to device manufacturers.
                </p>
              </div>
              <div style={PS.card}>
                <div style={S.statusRow}>
                  <div style={{
                    width: 32, height: 32, borderRadius: 6, flexShrink: 0,
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    background: ouiStatus?.found
                      ? 'color-mix(in srgb, var(--aegis-success) 15%, transparent)'
                      : 'color-mix(in srgb, var(--aegis-warning) 15%, transparent)',
                    color: ouiStatus?.found ? 'var(--aegis-success)' : 'var(--aegis-warning)',
                    fontSize: 14, fontWeight: 700,
                  }}>{ouiStatus?.found ? '✓' : '!'}</div>
                  <div style={{ flex: 1 }}>
                    {ouiStatus?.found ? (
                      <>
                        <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)' }}>
                          {ouiStatus.loaded?.toLocaleString()} vendors loaded
                        </div>
                        <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 1 }}>
                          {ouiStatus.size_kb} KB — updated {ouiStatus.modified}
                        </div>
                      </>
                    ) : (
                      <>
                        <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)' }}>OUI database not found</div>
                        <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 1 }}>Vendor identification unavailable</div>
                      </>
                    )}
                  </div>
                  <button onClick={downloadOui} disabled={ouiDownloading} style={{
                    ...PS.btnPrimary, padding: '6px 14px', fontSize: 11, opacity: ouiDownloading ? 0.6 : 1,
                  }}>{ouiDownloading ? 'Downloading...' : ouiStatus?.found ? 'Update' : 'Download'}</button>
                </div>
              </div>
            </div>
          )}

          {/* ═══ ENVIRONMENT ═══ */}
          {phase === PHASE.ENVIRONMENT && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div style={{ textAlign: 'center', padding: '4px 0' }}>
                <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>Deployment Environment</h2>
                <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 440, margin: '0 auto' }}>
                  Select the environment type to auto-tune detection sensitivity.
                  You can always adjust thresholds later in Settings.
                </p>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {ENV_PROFILES.map(ep => (
                  <div key={ep.key}
                       onClick={() => { setEnvProfile(ep.key); setEnvApplied(false) }}
                       style={{
                         ...PS.card, padding: '12px 16px', cursor: 'pointer',
                         borderColor: envProfile === ep.key ? 'var(--aegis-accent)' : undefined,
                         background: envProfile === ep.key ? 'color-mix(in srgb, var(--aegis-accent) 5%, var(--aegis-bg))' : undefined,
                         transition: 'all 0.15s',
                       }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                      <span style={{ fontSize: 18 }}>{ep.icon}</span>
                      <div style={{ flex: 1 }}>
                        <div style={{
                          fontSize: 12, fontWeight: 600,
                          color: envProfile === ep.key ? 'var(--aegis-accent)' : 'var(--aegis-text)',
                        }}>{ep.label}</div>
                        <div style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.4, marginTop: 2 }}>
                          {ep.desc}
                        </div>
                      </div>
                      {envProfile === ep.key && (
                        <div style={{
                          width: 18, height: 18, borderRadius: '50%',
                          background: 'var(--aegis-accent)', color: '#fff',
                          display: 'flex', alignItems: 'center', justifyContent: 'center',
                          fontSize: 10, fontWeight: 700, flexShrink: 0,
                        }}>✓</div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
              {envApplied && (
                <div style={{
                  padding: '8px 14px', borderRadius: 6, fontSize: 11,
                  background: 'color-mix(in srgb, var(--aegis-success) 10%, transparent)',
                  color: 'var(--aegis-success)',
                  border: '1px solid var(--aegis-success)',
                  textAlign: 'center',
                }}>Profile applied — thresholds updated</div>
              )}
            </div>
          )}

          {/* ═══ CHANNELS ═══ */}
          {phase === PHASE.CHANNELS && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div style={{ textAlign: 'center', padding: '4px 0' }}>
                <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>Channel Activity</h2>
                <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 440, margin: '0 auto' }}>
                  Overview of RF activity by channel. This helps you understand your environment before the infrastructure scan.
                </p>
              </div>

              {/* Channel hop warning */}
              <div style={{
                display: 'flex', gap: 10, padding: '10px 14px', borderRadius: 8,
                border: '1px solid color-mix(in srgb, var(--aegis-warning) 30%, transparent)',
                background: 'color-mix(in srgb, var(--aegis-warning) 5%, transparent)',
              }}>
                <span style={{ color: 'var(--aegis-warning)', fontWeight: 700, flexShrink: 0 }}>~</span>
                <p style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5, margin: 0 }}>
                  Channel counts reflect devices observed so far. APs that hop channels or use DFS may
                  appear on different channels between scans. Use this as a rough guide, not an exact map.
                </p>
              </div>

              {channelLoading && (
                <div style={{ textAlign: 'center', padding: '20px 0', color: 'var(--aegis-muted)', fontSize: 12 }}>
                  Loading channel data...
                </div>
              )}

              {channelData && (
                <>
                  {channelData.channels.length === 0 ? (
                    <div style={{ textAlign: 'center', padding: '20px 0', color: 'var(--aegis-muted)', fontSize: 12 }}>
                      No channel data yet — start monitoring or run a scan first.
                    </div>
                  ) : (
                    <>
                      {/* Group by band */}
                      {['2.4GHz', '5GHz', '6GHz'].map(band => {
                        const chans = channelData.channels.filter(c => c.band === band)
                        if (chans.length === 0) return null
                        const maxCount = Math.max(...chans.map(c => c.ap_count), 1)
                        return (
                          <div key={band} style={PS.card}>
                            <div style={{
                              padding: '8px 14px', fontSize: 11, fontWeight: 700,
                              color: 'var(--aegis-text)', borderBottom: '1px solid var(--aegis-border)',
                              textTransform: 'uppercase', letterSpacing: '0.5px',
                            }}>{band} — {chans.length} channel{chans.length !== 1 ? 's' : ''} active</div>
                            <div style={{ padding: '8px 14px' }}>
                              {chans.map(ch => (
                                <div key={ch.channel} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                                  <span style={{
                                    fontSize: 10, fontWeight: 600, width: 32, textAlign: 'right',
                                    color: 'var(--aegis-text)', fontVariantNumeric: 'tabular-nums',
                                  }}>ch{ch.channel}</span>
                                  <div style={{ flex: 1, height: 12, borderRadius: 3, background: 'var(--aegis-bg2)', overflow: 'hidden' }}>
                                    <div style={{
                                      height: '100%', borderRadius: 3,
                                      width: `${(ch.ap_count / maxCount) * 100}%`,
                                      background: band === '6GHz' ? 'var(--aegis-cyan)' : band === '5GHz' ? 'var(--aegis-accent)' : 'var(--aegis-success)',
                                    }} />
                                  </div>
                                  <span style={{ fontSize: 10, color: 'var(--aegis-muted)', width: 20, textAlign: 'right', fontVariantNumeric: 'tabular-nums' }}>
                                    {ch.ap_count}
                                  </span>
                                  <span style={{
                                    fontSize: 9, color: 'var(--aegis-muted)', width: 80,
                                    overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                                  }}>{ch.ssids.slice(0, 2).join(', ')}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )
                      })}

                      {/* Currently configured */}
                      {channelData.configured && (
                        <div style={{ fontSize: 10, color: 'var(--aegis-muted)', padding: '4px 0' }}>
                          Monitoring: 2.4GHz [{channelData.configured.channels_2g?.join(', ')}]
                          {channelData.configured.channels_5g?.length > 0 && `, 5GHz [${channelData.configured.channels_5g.length} channels]`}
                          {channelData.configured.enable_6g && channelData.configured.channels_6g?.length > 0 && `, 6GHz [${channelData.configured.channels_6g.length} channels]`}
                        </div>
                      )}
                    </>
                  )}
                </>
              )}
            </div>
          )}

          {/* ═══ SCAN INTRO ═══ */}
          {phase === PHASE.SCAN_INTRO && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div style={{ textAlign: 'center', padding: '4px 0' }}>
                <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
                  Identify Your Infrastructure
                </h2>
                <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 420, margin: '0 auto' }}>
                  Aegis-6 will listen for nearby access points, then let you choose
                  which ones are <strong style={{ color: 'var(--aegis-text)' }}>yours</strong>.
                  Nothing is authorized automatically.
                </p>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 12 }}>
                {[
                  { num: '1', title: 'Scan', desc: 'Listen to your WiFi environment' },
                  { num: '2', title: 'Review', desc: 'See every AP grouped by network' },
                  { num: '3', title: 'Approve', desc: 'You choose what to authorize' },
                ].map(step => (
                  <div key={step.num} style={{ ...PS.card, padding: '14px 12px', textAlign: 'center' }}>
                    <div style={{ fontSize: 18, fontWeight: 700, color: 'var(--aegis-accent)', marginBottom: 4 }}>{step.num}</div>
                    <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 2 }}>{step.title}</div>
                    <div style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.4 }}>{step.desc}</div>
                  </div>
                ))}
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 16px', ...PS.card }}>
                <span style={{ fontSize: 11, color: 'var(--aegis-muted)', whiteSpace: 'nowrap' }}>Scan duration</span>
                <div style={{ display: 'flex', gap: 6, flex: 1 }}>
                  {[{ v: 60, label: '1 min' }, { v: 120, label: '2 min' }, { v: 300, label: '5 min' }, { v: 600, label: '10 min' }].map(opt => (
                    <button key={opt.v} onClick={() => setDuration(opt.v)} style={{
                      flex: 1, padding: '6px 0', borderRadius: 6, fontSize: 11, fontWeight: 600,
                      cursor: 'pointer', transition: 'all 0.15s', border: 'none',
                      background: duration === opt.v ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                      color: duration === opt.v ? '#fff' : 'var(--aegis-muted)',
                    }}>{opt.label}</button>
                  ))}
                </div>
              </div>
              <div style={{
                display: 'flex', gap: 12, padding: '12px 16px', borderRadius: 8,
                border: '1px solid color-mix(in srgb, var(--aegis-warning) 30%, transparent)',
                background: 'color-mix(in srgb, var(--aegis-warning) 6%, transparent)',
              }}>
                <div style={{
                  width: 32, height: 32, borderRadius: 6, flexShrink: 0,
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  background: 'color-mix(in srgb, var(--aegis-warning) 15%, transparent)',
                  fontSize: 16, color: 'var(--aegis-warning)', fontWeight: 700,
                }}>!</div>
                <div>
                  <div style={{ fontSize: 11, fontWeight: 700, color: 'var(--aegis-warning)', marginBottom: 2 }}>Run in a trusted environment</div>
                  <p style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5, margin: 0 }}>
                    Attacker devices nearby will appear in results. Review each group carefully — when in doubt, leave it unchecked.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* ═══ SCANNING ═══ */}
          {phase === PHASE.SCANNING && (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 24, padding: '16px 0' }}>
              <div style={{ position: 'relative', width: 160, height: 160 }}>
                <div style={{
                  position: 'absolute', inset: 0, borderRadius: '50%',
                  border: '2px solid var(--aegis-accent)', opacity: 0.2,
                  animation: 'setupPulse 2s ease-out infinite',
                }} />
                <div style={{ position: 'absolute', inset: 20, borderRadius: '50%', border: '1px solid var(--aegis-border)' }} />
                <div style={{
                  position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column',
                  alignItems: 'center', justifyContent: 'center',
                }}>
                  <div style={{ fontSize: 36, fontWeight: 800, color: 'var(--aegis-text)', lineHeight: 1, fontVariantNumeric: 'tabular-nums' }}>
                    {progress.devices_found}
                  </div>
                  <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 2 }}>devices found</div>
                </div>
              </div>
              <div style={{ width: '100%', maxWidth: 360 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'var(--aegis-muted)', marginBottom: 8 }}>
                  <span>Scanning for access points...</span>
                  <span style={{ fontVariantNumeric: 'tabular-nums' }}>{Math.round(progress.elapsed)}s / {duration}s</span>
                </div>
                <div style={{ width: '100%', height: 6, borderRadius: 3, background: 'var(--aegis-bg)', overflow: 'hidden' }}>
                  <div style={{ height: '100%', borderRadius: 3, width: `${pct}%`, background: 'var(--aegis-accent)', transition: 'width 0.5s linear' }} />
                </div>
              </div>
              <p style={{ fontSize: 10, color: 'var(--aegis-muted)', textAlign: 'center', maxWidth: 320, lineHeight: 1.5 }}>
                The longer you scan, the more reliably Aegis-6 can distinguish your infrastructure from transient neighbor APs.
              </p>
            </div>
          )}

          {/* ═══ REVIEW ═══ */}
          {phase === PHASE.REVIEW && (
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
                      These devices have been deselected. OUI alone is not proof of malice (ESP32 is used in legitimate IoT),
                      but exercise caution before authorizing.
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
                  <button onClick={() => {
                    const all = new Set(); groups.forEach(g => g.devices.forEach(d => all.add(d.bssid))); setSelected(all)
                  }} style={{ ...PS.btnGhost, padding: '4px 10px', fontSize: 10 }}>Select All</button>
                  <button onClick={() => setSelected(new Set())} style={{ ...PS.btnGhost, padding: '4px 10px', fontSize: 10 }}>Clear All</button>
                </div>
              )}

              {groups.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '40px 0', color: 'var(--aegis-muted)', fontSize: 12 }}>
                  No stable access points found. Try a longer scan or move closer to your infrastructure.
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
                             onClick={() => toggleGroup(group)}>
                          <input type="checkbox" checked={allChecked}
                                 ref={el => { if (el) el.indeterminate = someChecked && !allChecked }}
                                 onChange={() => toggleGroup(group)}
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
                                  background: `color-mix(in srgb, ${threatBorder} 15%, transparent)`,
                                  color: threatBorder,
                                }}>{group.threat_tool}</span>
                              )}
                            </div>
                            <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 1 }}>{group.vendor || group.oui}</div>
                          </div>
                          <button onClick={(e) => { e.stopPropagation(); toggleExpand(gi) }} style={{
                            background: 'none', border: 'none', cursor: 'pointer', color: 'var(--aegis-muted)',
                            fontSize: 10, padding: '4px 6px',
                            transform: expanded ? 'rotate(180deg)' : 'rotate(0deg)', transition: 'transform 0.2s',
                          }}>▼</button>
                        </div>
                        {expanded && (
                          <div style={{ borderTop: '1px solid var(--aegis-border)', padding: '6px 14px 10px' }}>
                            {group.devices.map(dev => {
                              const devThreat = !!dev.threat_level
                              return (
                                <div key={dev.bssid} style={{
                                  display: 'flex', alignItems: 'center', gap: 10, padding: '5px 0 5px 26px',
                                  opacity: devThreat && !selected.has(dev.bssid) ? 0.6 : 1,
                                }}>
                                  <input type="checkbox" checked={selected.has(dev.bssid)}
                                         onChange={() => toggleDevice(dev.bssid)}
                                         style={{ cursor: 'pointer', accentColor: devThreat ? 'var(--aegis-danger)' : 'var(--aegis-accent)', width: 14, height: 14 }} />
                                  <span style={{
                                    fontSize: 10, fontFamily: 'monospace',
                                    color: devThreat ? 'var(--aegis-danger)' : selected.has(dev.bssid) ? 'var(--aegis-text)' : 'var(--aegis-muted)',
                                  }}>{dev.bssid}</span>
                                  <div style={{ display: 'flex', gap: 6, marginLeft: 'auto', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                                    {dev.threat_tool && <span style={{
                                      fontSize: 8, padding: '1px 4px', borderRadius: 3,
                                      background: 'color-mix(in srgb, var(--aegis-danger) 15%, transparent)',
                                      color: 'var(--aegis-danger)', fontWeight: 700,
                                    }}>THREAT</span>}
                                    {dev.he_capable && <span style={{
                                      fontSize: 9, padding: '1px 5px', borderRadius: 3,
                                      background: 'color-mix(in srgb, var(--aegis-cyan) 15%, transparent)',
                                      color: 'var(--aegis-cyan)', fontWeight: 600,
                                    }}>WiFi 6</span>}
                                    {(dev.security === 'OPEN' || dev.security === 'WEP') && <span style={{
                                      fontSize: 9, padding: '1px 5px', borderRadius: 3,
                                      background: 'color-mix(in srgb, var(--aegis-danger) 12%, transparent)',
                                      color: 'var(--aegis-danger)', fontWeight: 600,
                                    }}>{dev.security}</span>}
                                    {dev.security && dev.security !== 'OPEN' && dev.security !== 'WEP' && (
                                      <span style={{ fontSize: 9, color: 'var(--aegis-muted)' }}>{dev.security}</span>
                                    )}
                                    <span style={{ fontSize: 9, color: 'var(--aegis-muted)' }}>ch{dev.channels.join(',')}</span>
                                    <span style={{ fontSize: 9, color: 'var(--aegis-muted)', fontVariantNumeric: 'tabular-nums' }}>
                                      ~{dev.dist_ft > 0 ? `${Math.round(dev.dist_ft)}ft` : '?'}
                                    </span>
                                    <span style={{ fontSize: 9, color: 'var(--aegis-muted)', fontVariantNumeric: 'tabular-nums' }}>
                                      {dev.rssi_avg}dBm
                                    </span>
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
          )}

          {/* ═══ DONE ═══ */}
          {phase === PHASE.DONE && (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 16, padding: '16px 0' }}>
              <div style={{
                width: 56, height: 56, borderRadius: '50%',
                background: 'color-mix(in srgb, var(--aegis-success) 15%, transparent)',
                border: '2px solid var(--aegis-success)',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                fontSize: 24, color: 'var(--aegis-success)',
              }}>✓</div>
              <div style={{ textAlign: 'center' }}>
                <h3 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
                  Setup Complete
                </h3>
                <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, margin: 0, maxWidth: 400 }}>
                  Hardware configured{ouiStatus?.found ? `, ${ouiStatus.loaded?.toLocaleString()} vendors loaded` : ''}
                  {envApplied ? `, ${envProfile.replace(/_/g, ' ')} profile active` : ''}
                  {selected.size > 0 ? `, and ${selected.size} device${selected.size !== 1 ? 's' : ''} authorized` : ''}.
                  Aegis-6 is ready to monitor.
                </p>
              </div>

              {/* Save as mission */}
              <div style={{ ...PS.card, padding: '14px 18px', width: '100%', maxWidth: 400 }}>
                <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 8 }}>
                  Save as Mission Profile
                </div>
                <p style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.4, margin: '0 0 10px' }}>
                  Save this configuration so you can reload it at this location later.
                </p>
                {missionSaved ? (
                  <div style={{ fontSize: 11, color: 'var(--aegis-success)', fontWeight: 600, textAlign: 'center', padding: 8 }}>
                    Mission "{missionName}" saved
                  </div>
                ) : (
                  <div style={{ display: 'flex', gap: 8 }}>
                    <input
                      type="text"
                      value={missionName}
                      onChange={e => setMissionName(e.target.value)}
                      placeholder="e.g. Office-Floor3"
                      style={{
                        flex: 1, padding: '6px 10px', fontSize: 11,
                        background: 'var(--aegis-bg2)', color: 'var(--aegis-text)',
                        border: '1px solid var(--aegis-border)', borderRadius: 6,
                        outline: 'none',
                      }}
                      onKeyDown={e => { if (e.key === 'Enter' && missionName.trim()) saveMission() }}
                    />
                    <button
                      onClick={saveMission}
                      disabled={missionSaving || !missionName.trim()}
                      style={{
                        ...PS.btnGhost, padding: '6px 14px', fontSize: 11,
                        opacity: missionSaving || !missionName.trim() ? 0.5 : 1,
                        color: 'var(--aegis-accent)', borderColor: 'var(--aegis-accent)',
                      }}
                    >{missionSaving ? 'Saving...' : 'Save'}</button>
                  </div>
                )}
              </div>

              <div style={{ ...PS.card, padding: '10px 16px', width: '100%', maxWidth: 400, textAlign: 'center', fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5 }}>
                You can re-run this wizard or adjust settings anytime from the toolbar.
              </div>
            </div>
          )}
        </div>

        {/* ── Footer actions ── */}
        <div style={{
          display: 'flex', justifyContent: (phase === PHASE.REVIEW) ? 'space-between' : 'flex-end',
          alignItems: 'center', gap: 8,
          padding: '12px 24px', borderTop: '1px solid var(--aegis-border)',
        }}>
          {phase === PHASE.HARDWARE && (
            <>
              <button onClick={skipSetup} style={PS.btnGhost}>Skip for Now</button>
              <div style={{ display: 'flex', gap: 8 }}>
                {hwDetected && !hwConfigured && (
                  <button onClick={autoConfigureHw} disabled={hwLoading} style={{
                    ...PS.btnGhost, color: 'var(--aegis-text)', opacity: hwLoading ? 0.6 : 1,
                  }}>{hwLoading ? 'Configuring...' : 'Auto-Configure'}</button>
                )}
                {!hwDetected && !hwLoading && (
                  <button onClick={detectHardware} style={PS.btnPrimary}>Retry Detection</button>
                )}
                <button onClick={() => setPhase(PHASE.OUI)} style={PS.btnPrimary}>
                  {hwConfigured ? 'Next' : 'Skip to OUI'}
                </button>
              </div>
            </>
          )}
          {phase === PHASE.OUI && (
            <>
              <button onClick={() => setPhase(PHASE.HARDWARE)} style={PS.btnGhost}>Back</button>
              <button onClick={() => setPhase(PHASE.ENVIRONMENT)} style={PS.btnPrimary}>Next</button>
            </>
          )}
          {phase === PHASE.ENVIRONMENT && (
            <>
              <button onClick={() => setPhase(PHASE.OUI)} style={PS.btnGhost}>Back</button>
              <div style={{ display: 'flex', gap: 8 }}>
                {!envApplied && (
                  <button onClick={applyEnvironment} disabled={envApplying} style={{
                    ...PS.btnGhost, color: 'var(--aegis-accent)', borderColor: 'var(--aegis-accent)',
                    opacity: envApplying ? 0.6 : 1,
                  }}>{envApplying ? 'Applying...' : 'Apply Profile'}</button>
                )}
                <button onClick={() => { if (!envApplied) applyEnvironment().then(() => setPhase(PHASE.CHANNELS)); else setPhase(PHASE.CHANNELS) }}
                        style={PS.btnPrimary}>Next</button>
              </div>
            </>
          )}
          {phase === PHASE.CHANNELS && (
            <>
              <button onClick={() => setPhase(PHASE.ENVIRONMENT)} style={PS.btnGhost}>Back</button>
              <div style={{ display: 'flex', gap: 8 }}>
                <button onClick={loadChannels} disabled={channelLoading} style={{ ...PS.btnGhost, fontSize: 11 }}>
                  {channelLoading ? 'Loading...' : 'Refresh'}
                </button>
                <button onClick={() => setPhase(PHASE.SCAN_INTRO)} style={PS.btnPrimary}>Next</button>
              </div>
            </>
          )}
          {phase === PHASE.SCAN_INTRO && (
            <>
              <button onClick={() => setPhase(PHASE.CHANNELS)} style={PS.btnGhost}>Back</button>
              <div style={{ display: 'flex', gap: 8 }}>
                <button onClick={skipSetup} style={PS.btnGhost}>Skip</button>
                <button onClick={startLearning} style={PS.btnPrimary}>Start Scanning</button>
              </div>
            </>
          )}
          {phase === PHASE.SCANNING && (
            <button onClick={stopEarly} style={{
              ...PS.btnGhost, color: 'var(--aegis-warning)',
              borderColor: 'color-mix(in srgb, var(--aegis-warning) 40%, transparent)',
            }}>Stop Early & Review</button>
          )}
          {phase === PHASE.REVIEW && (
            <>
              <button onClick={() => { setPhase(PHASE.SCAN_INTRO); setGroups([]); setSelected(new Set()) }} style={PS.btnGhost}>Rescan</button>
              <div style={{ display: 'flex', gap: 8 }}>
                <button onClick={skipSetup} style={PS.btnGhost}>Skip</button>
                <button onClick={approveSelected} disabled={approving || selected.size === 0} style={{
                  ...PS.btnPrimary,
                  opacity: (approving || selected.size === 0) ? 0.5 : 1,
                  cursor: (approving || selected.size === 0) ? 'not-allowed' : 'pointer',
                }}>
                  {approving ? 'Authorizing...' : `Authorize ${selected.size} Device${selected.size !== 1 ? 's' : ''}`}
                </button>
              </div>
            </>
          )}
          {phase === PHASE.DONE && (
            <button onClick={finishDone} style={PS.btnPrimary}>Done</button>
          )}
        </div>
      </div>

      <style>{`
        @keyframes setupPulse {
          0% { transform: scale(1); opacity: 0.3; }
          100% { transform: scale(1.4); opacity: 0; }
        }
      `}</style>
    </div>
  )
}

/** Hardware status row */
function HwRow({ label, count, detail, ok }) {
  return (
    <div style={{
      background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)',
      borderRadius: 8, overflow: 'hidden',
    }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 14px' }}>
        <div style={{
          width: 32, height: 32, borderRadius: 6, flexShrink: 0,
          display: 'flex', alignItems: 'center', justifyContent: 'center',
          background: ok
            ? 'color-mix(in srgb, var(--aegis-success) 15%, transparent)'
            : 'color-mix(in srgb, var(--aegis-muted) 10%, transparent)',
          color: ok ? 'var(--aegis-success)' : 'var(--aegis-muted)',
          fontSize: 14, fontWeight: 700,
        }}>{ok ? '✓' : '—'}</div>
        <div style={{ flex: 1 }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)' }}>
            {label} <span style={{ color: 'var(--aegis-muted)', fontWeight: 400 }}>({count})</span>
          </div>
          <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 1, fontFamily: detail && ok ? 'monospace' : 'inherit' }}>
            {detail || 'None detected'}
          </div>
        </div>
      </div>
    </div>
  )
}
