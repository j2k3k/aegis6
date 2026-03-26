import { useState, useEffect, useRef } from 'react'
import { showToast } from './ActionToast'
import { apiFetch } from '../hooks/useApi'

/**
 * SetupWizard — User-initiated infrastructure learning flow.
 *
 * Flow:
 *   1. INTRO  — Explain what this does, why it matters, security warning
 *   2. LEARN  — Live scanning with animated feedback
 *   3. REVIEW — Grouped results with approve/reject per group
 *   4. DONE   — Summary of what was authorized
 *
 * Key design: NOTHING is auto-authorized. The user must explicitly approve
 * each group to avoid baselining attacker infrastructure.
 */

const STEPS = ['Setup', 'Scan', 'Review', 'Done']
const PHASE = { INTRO: 0, LEARNING: 1, REVIEW: 2, DONE: 3 }

// ── Shared styles ──────────────────────────────────────────────
const S = {
  overlay: {
    position: 'fixed', inset: 0, zIndex: 9999,
    background: 'rgba(0,0,0,0.7)', display: 'flex',
    alignItems: 'center', justifyContent: 'center',
    backdropFilter: 'blur(4px)',
  },
  modal: {
    background: 'var(--aegis-bg2)',
    border: '1px solid var(--aegis-border)',
    borderRadius: 12,
    width: '100%', maxWidth: 640,
    maxHeight: '88vh', overflow: 'hidden',
    display: 'flex', flexDirection: 'column',
    boxShadow: '0 24px 48px rgba(0,0,0,0.4)',
  },
  btnPrimary: {
    background: 'var(--aegis-accent)', color: '#fff',
    border: 'none', borderRadius: 6,
    padding: '10px 20px', fontSize: 12, fontWeight: 600,
    cursor: 'pointer', transition: 'opacity 0.15s',
  },
  btnGhost: {
    background: 'transparent', color: 'var(--aegis-muted)',
    border: '1px solid var(--aegis-border)', borderRadius: 6,
    padding: '10px 16px', fontSize: 12, fontWeight: 500,
    cursor: 'pointer', transition: 'all 0.15s',
  },
  card: {
    background: 'var(--aegis-bg)',
    border: '1px solid var(--aegis-border)',
    borderRadius: 8, overflow: 'hidden',
  },
}

export function SetupWizard({ onClose, onComplete }) {
  const [phase, setPhase] = useState(PHASE.INTRO)
  const [duration, setDuration] = useState(120)
  const [progress, setProgress] = useState({ elapsed: 0, devices_found: 0 })
  const [groups, setGroups] = useState([])
  const [totalSeen, setTotalSeen] = useState(0)
  const [selected, setSelected] = useState(new Set())
  const [approving, setApproving] = useState(false)
  const [expandedGroups, setExpandedGroups] = useState(new Set())
  const pollRef = useRef(null)

  // ── Polling ──
  useEffect(() => {
    if (phase !== PHASE.LEARNING) return
    const poll = async () => {
      const data = await apiFetch('/api/infrastructure/learn/status')
      if (!data) return
      setProgress(data)
      // Sync duration from backend in case of desync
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
      setPhase(PHASE.LEARNING)
    } else {
      showToast(data?.error || 'Failed to start', 'error')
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
      const allBssids = new Set()
      for (const g of (data.groups || [])) {
        for (const d of g.devices) allBssids.add(d.bssid)
      }
      setSelected(allBssids)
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
      await apiFetch('/api/infrastructure/complete-setup', { method: 'POST' })
      setPhase(PHASE.DONE)
      onComplete?.()
    } else {
      showToast('Approval failed', 'error')
    }
    setApproving(false)
  }

  const skipSetup = async () => {
    // Don't mark complete — allow re-prompt next time
    onClose()
  }

  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape' && phase !== PHASE.LEARNING) onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose, phase])

  const pct = duration > 0 ? Math.min(100, (progress.elapsed / duration) * 100) : 0
  const stableCount = groups.reduce((a, g) => a + g.devices.length, 0)

  return (
    <div style={S.overlay}
         onClick={phase !== PHASE.LEARNING ? onClose : undefined}
         role="dialog" aria-modal="true" aria-label="Infrastructure Setup Wizard">
      <div style={S.modal} onClick={e => e.stopPropagation()}>

        {/* ── Step indicator ── */}
        <div style={{
          display: 'flex', alignItems: 'center', gap: 0,
          padding: '16px 24px 12px', borderBottom: '1px solid var(--aegis-border)',
        }}>
          {STEPS.map((label, i) => (
            <div key={i} style={{ display: 'flex', alignItems: 'center', flex: i < STEPS.length - 1 ? 1 : 'none' }}>
              <div style={{
                display: 'flex', alignItems: 'center', gap: 8,
                opacity: i <= phase ? 1 : 0.35,
              }}>
                <div style={{
                  width: 24, height: 24, borderRadius: '50%',
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  fontSize: 11, fontWeight: 700,
                  background: i < phase ? 'var(--aegis-success)' : i === phase ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                  color: i <= phase ? '#fff' : 'var(--aegis-muted)',
                  border: i > phase ? '1px solid var(--aegis-border)' : 'none',
                  transition: 'all 0.3s',
                }}>
                  {i < phase ? '✓' : i + 1}
                </div>
                <span style={{
                  fontSize: 11, fontWeight: i === phase ? 600 : 400,
                  color: i === phase ? 'var(--aegis-text)' : 'var(--aegis-muted)',
                  whiteSpace: 'nowrap',
                }}>{label}</span>
              </div>
              {i < STEPS.length - 1 && (
                <div style={{
                  flex: 1, height: 1, margin: '0 12px',
                  background: i < phase ? 'var(--aegis-success)' : 'var(--aegis-border)',
                  transition: 'background 0.3s',
                }} />
              )}
            </div>
          ))}
        </div>

        {/* ── Content area ── */}
        <div style={{ flex: 1, overflow: 'auto', padding: 24 }}>

          {/* ── INTRO ── */}
          {phase === PHASE.INTRO && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              {/* Hero */}
              <div style={{ textAlign: 'center', padding: '8px 0' }}>
                <div style={{
                  width: 56, height: 56, borderRadius: '50%', margin: '0 auto 12px',
                  background: 'var(--aegis-bg)', border: '2px solid var(--aegis-accent)',
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                }}>
                  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-accent)"
                       strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M4.9 16.1C1 12.2 1 5.8 4.9 1.9"/>
                    <path d="M7.8 4.7a6.14 6.14 0 0 0-.8 7.5"/>
                    <circle cx="12" cy="9" r="2"/>
                    <path d="M16.2 4.7a6.14 6.14 0 0 1 .8 7.5"/>
                    <path d="M19.1 1.9a10.14 10.14 0 0 1 0 14.2"/>
                  </svg>
                </div>
                <h2 style={{
                  fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)',
                  margin: '0 0 6px',
                }}>
                  Identify Your Infrastructure
                </h2>
                <p style={{
                  fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5,
                  maxWidth: 420, margin: '0 auto',
                }}>
                  Aegis-6 needs to learn which access points belong to you so it can
                  focus on detecting <strong style={{ color: 'var(--aegis-text)' }}>rogue and unknown</strong> devices.
                </p>
              </div>

              {/* How it works */}
              <div style={{
                display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 12,
              }}>
                {[
                  { num: '1', title: 'Scan', desc: 'Listen to your WiFi environment' },
                  { num: '2', title: 'Review', desc: 'See every AP grouped by network' },
                  { num: '3', title: 'Approve', desc: 'You choose what to authorize' },
                ].map(step => (
                  <div key={step.num} style={{
                    ...S.card, padding: '14px 12px', textAlign: 'center',
                  }}>
                    <div style={{
                      fontSize: 18, fontWeight: 700, color: 'var(--aegis-accent)',
                      marginBottom: 4,
                    }}>{step.num}</div>
                    <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 2 }}>
                      {step.title}
                    </div>
                    <div style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.4 }}>
                      {step.desc}
                    </div>
                  </div>
                ))}
              </div>

              {/* Duration picker */}
              <div style={{
                display: 'flex', alignItems: 'center', gap: 12,
                padding: '12px 16px', ...S.card,
              }}>
                <span style={{ fontSize: 11, color: 'var(--aegis-muted)', whiteSpace: 'nowrap' }}>
                  Scan duration
                </span>
                <div style={{ display: 'flex', gap: 6, flex: 1 }}>
                  {[
                    { v: 60, label: '1 min' },
                    { v: 120, label: '2 min' },
                    { v: 300, label: '5 min' },
                    { v: 600, label: '10 min' },
                  ].map(opt => (
                    <button key={opt.v} onClick={() => setDuration(opt.v)} style={{
                      flex: 1, padding: '6px 0', borderRadius: 6, fontSize: 11, fontWeight: 600,
                      cursor: 'pointer', transition: 'all 0.15s', border: 'none',
                      background: duration === opt.v ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                      color: duration === opt.v ? '#fff' : 'var(--aegis-muted)',
                    }}>
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Security warning */}
              <div style={{
                display: 'flex', gap: 12, padding: '12px 16px',
                borderRadius: 8, border: '1px solid color-mix(in srgb, var(--aegis-warning) 30%, transparent)',
                background: 'color-mix(in srgb, var(--aegis-warning) 6%, transparent)',
              }}>
                <div style={{
                  width: 32, height: 32, borderRadius: 6, flexShrink: 0,
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  background: 'color-mix(in srgb, var(--aegis-warning) 15%, transparent)',
                  fontSize: 16,
                }}>
                  !
                </div>
                <div>
                  <div style={{ fontSize: 11, fontWeight: 700, color: 'var(--aegis-warning)', marginBottom: 2 }}>
                    Run in a trusted environment
                  </div>
                  <p style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5, margin: 0 }}>
                    Any nearby attacker devices will appear in results. Review each group
                    carefully — when in doubt, leave it unchecked.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* ── LEARNING ── */}
          {phase === PHASE.LEARNING && (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 24, padding: '16px 0' }}>
              {/* Animated radar ring */}
              <div style={{
                position: 'relative', width: 160, height: 160,
              }}>
                {/* Outer pulse ring */}
                <div style={{
                  position: 'absolute', inset: 0, borderRadius: '50%',
                  border: '2px solid var(--aegis-accent)',
                  opacity: 0.2,
                  animation: 'setupPulse 2s ease-out infinite',
                }} />
                {/* Inner ring */}
                <div style={{
                  position: 'absolute', inset: 20, borderRadius: '50%',
                  border: '1px solid var(--aegis-border)',
                }} />
                {/* Center content */}
                <div style={{
                  position: 'absolute', inset: 0,
                  display: 'flex', flexDirection: 'column',
                  alignItems: 'center', justifyContent: 'center',
                }}>
                  <div style={{
                    fontSize: 36, fontWeight: 800, color: 'var(--aegis-text)',
                    lineHeight: 1, fontVariantNumeric: 'tabular-nums',
                  }}>
                    {progress.devices_found}
                  </div>
                  <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 2 }}>
                    devices found
                  </div>
                </div>
              </div>

              {/* Progress bar */}
              <div style={{ width: '100%', maxWidth: 360 }}>
                <div style={{
                  display: 'flex', justifyContent: 'space-between',
                  fontSize: 11, color: 'var(--aegis-muted)', marginBottom: 8,
                }}>
                  <span>Scanning for access points...</span>
                  <span style={{ fontVariantNumeric: 'tabular-nums' }}>
                    {Math.round(progress.elapsed)}s / {duration}s
                  </span>
                </div>
                <div style={{
                  width: '100%', height: 6, borderRadius: 3,
                  background: 'var(--aegis-bg)', overflow: 'hidden',
                }}>
                  <div style={{
                    height: '100%', borderRadius: 3,
                    width: `${pct}%`,
                    background: 'var(--aegis-accent)',
                    transition: 'width 0.5s linear',
                  }} />
                </div>
              </div>

              {/* Tip text */}
              <p style={{ fontSize: 10, color: 'var(--aegis-muted)', textAlign: 'center', maxWidth: 320, lineHeight: 1.5 }}>
                The longer you scan, the more reliably Aegis-6 can distinguish your
                infrastructure from transient neighbor APs.
              </p>
            </div>
          )}

          {/* ── REVIEW ── */}
          {phase === PHASE.REVIEW && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              {/* Summary bar */}
              <div style={{
                display: 'flex', justifyContent: 'space-between', alignItems: 'center',
              }}>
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
                }}>
                  {selected.size} selected
                </div>
              </div>

              {/* Select all / none */}
              {groups.length > 0 && (
                <div style={{ display: 'flex', gap: 8, fontSize: 10 }}>
                  <button onClick={() => {
                    const all = new Set()
                    groups.forEach(g => g.devices.forEach(d => all.add(d.bssid)))
                    setSelected(all)
                  }} style={{ ...S.btnGhost, padding: '4px 10px', fontSize: 10 }}>
                    Select All
                  </button>
                  <button onClick={() => setSelected(new Set())}
                          style={{ ...S.btnGhost, padding: '4px 10px', fontSize: 10 }}>
                    Clear All
                  </button>
                </div>
              )}

              {groups.length === 0 ? (
                <div style={{
                  textAlign: 'center', padding: '40px 0',
                  color: 'var(--aegis-muted)', fontSize: 12,
                }}>
                  No stable access points found. Try a longer scan or move closer to your infrastructure.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {groups.map((group, gi) => {
                    const groupBssids = group.devices.map(d => d.bssid)
                    const allChecked = groupBssids.every(b => selected.has(b))
                    const someChecked = groupBssids.some(b => selected.has(b))
                    const expanded = expandedGroups.has(gi)

                    return (
                      <div key={gi} style={S.card}>
                        {/* Group header */}
                        <div style={{
                          display: 'flex', alignItems: 'center', gap: 10,
                          padding: '10px 14px', cursor: 'pointer',
                        }} onClick={() => toggleGroup(group)}>
                          <input type="checkbox" checked={allChecked}
                                 ref={el => { if (el) el.indeterminate = someChecked && !allChecked }}
                                 onChange={() => toggleGroup(group)}
                                 style={{ cursor: 'pointer', accentColor: 'var(--aegis-accent)', width: 16, height: 16 }}
                                 onClick={e => e.stopPropagation()} />
                          <div style={{ flex: 1, minWidth: 0 }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                              <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--aegis-text)' }}>
                                {group.ssid || '<Hidden SSID>'}
                              </span>
                              <span style={{
                                fontSize: 9, fontWeight: 600, padding: '2px 6px', borderRadius: 4,
                                background: 'color-mix(in srgb, var(--aegis-accent) 12%, transparent)',
                                color: 'var(--aegis-accent)',
                              }}>
                                {group.devices.length} AP{group.devices.length !== 1 ? 's' : ''}
                              </span>
                            </div>
                            <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 1 }}>
                              {group.vendor || group.oui}
                            </div>
                          </div>
                          <button onClick={(e) => { e.stopPropagation(); toggleExpand(gi) }}
                                  style={{
                                    background: 'none', border: 'none', cursor: 'pointer',
                                    color: 'var(--aegis-muted)', fontSize: 10, padding: '4px 6px',
                                    transform: expanded ? 'rotate(180deg)' : 'rotate(0deg)',
                                    transition: 'transform 0.2s',
                                  }}>
                            ▼
                          </button>
                        </div>

                        {/* Expanded device list */}
                        {expanded && (
                          <div style={{
                            borderTop: '1px solid var(--aegis-border)',
                            padding: '6px 14px 10px',
                          }}>
                            {group.devices.map(dev => (
                              <div key={dev.bssid} style={{
                                display: 'flex', alignItems: 'center', gap: 10,
                                padding: '5px 0 5px 26px',
                              }}>
                                <input type="checkbox" checked={selected.has(dev.bssid)}
                                       onChange={() => toggleDevice(dev.bssid)}
                                       style={{ cursor: 'pointer', accentColor: 'var(--aegis-accent)', width: 14, height: 14 }} />
                                <span style={{
                                  fontSize: 10, fontFamily: 'monospace',
                                  color: selected.has(dev.bssid) ? 'var(--aegis-text)' : 'var(--aegis-muted)',
                                  transition: 'color 0.15s',
                                }}>
                                  {dev.bssid}
                                </span>
                                <div style={{ display: 'flex', gap: 6, marginLeft: 'auto' }}>
                                  {dev.he_capable && (
                                    <span style={{
                                      fontSize: 9, padding: '1px 5px', borderRadius: 3,
                                      background: 'color-mix(in srgb, var(--aegis-cyan) 15%, transparent)',
                                      color: 'var(--aegis-cyan)', fontWeight: 600,
                                    }}>WiFi 6</span>
                                  )}
                                  <span style={{ fontSize: 9, color: 'var(--aegis-muted)' }}>
                                    ch{dev.channels.join(',')}
                                  </span>
                                  <span style={{ fontSize: 9, color: 'var(--aegis-muted)' }}>
                                    {dev.security || 'Open'}
                                  </span>
                                  <span style={{ fontSize: 9, color: 'var(--aegis-muted)' }}>
                                    {dev.beacon_count}x
                                  </span>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          )}

          {/* ── DONE ── */}
          {phase === PHASE.DONE && (
            <div style={{
              display: 'flex', flexDirection: 'column', alignItems: 'center',
              gap: 16, padding: '24px 0',
            }}>
              <div style={{
                width: 56, height: 56, borderRadius: '50%',
                background: 'color-mix(in srgb, var(--aegis-success) 15%, transparent)',
                border: '2px solid var(--aegis-success)',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                fontSize: 24, color: 'var(--aegis-success)',
              }}>
                ✓
              </div>
              <div style={{ textAlign: 'center' }}>
                <h3 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
                  Infrastructure Authorized
                </h3>
                <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, margin: 0 }}>
                  {selected.size} device{selected.size !== 1 ? 's' : ''} across {groups.length} network{groups.length !== 1 ? 's' : ''} are
                  now trusted. Alerts will focus on unknown and suspicious activity.
                </p>
              </div>
              <div style={{
                ...S.card, padding: '10px 16px', width: '100%', maxWidth: 320,
                textAlign: 'center', fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5,
              }}>
                You can re-run this wizard anytime from the toolbar to add new infrastructure.
              </div>
            </div>
          )}
        </div>

        {/* ── Footer actions ── */}
        <div style={{
          display: 'flex', justifyContent: phase === PHASE.REVIEW ? 'space-between' : 'flex-end',
          alignItems: 'center', gap: 8,
          padding: '12px 24px', borderTop: '1px solid var(--aegis-border)',
        }}>
          {phase === PHASE.INTRO && (
            <>
              <button onClick={skipSetup} style={S.btnGhost}>Skip for Now</button>
              <button onClick={startLearning} style={S.btnPrimary}>
                Start Scanning
              </button>
            </>
          )}
          {phase === PHASE.LEARNING && (
            <button onClick={stopEarly} style={{
              ...S.btnGhost,
              color: 'var(--aegis-warning)',
              borderColor: 'color-mix(in srgb, var(--aegis-warning) 40%, transparent)',
            }}>
              Stop Early & Review
            </button>
          )}
          {phase === PHASE.REVIEW && (
            <>
              <button onClick={() => { setPhase(PHASE.INTRO); setGroups([]); setSelected(new Set()) }}
                      style={S.btnGhost}>
                Rescan
              </button>
              <div style={{ display: 'flex', gap: 8 }}>
                <button onClick={skipSetup} style={S.btnGhost}>Skip</button>
                <button onClick={approveSelected}
                        disabled={approving || selected.size === 0}
                        style={{
                          ...S.btnPrimary,
                          opacity: (approving || selected.size === 0) ? 0.5 : 1,
                          cursor: (approving || selected.size === 0) ? 'not-allowed' : 'pointer',
                        }}>
                  {approving ? 'Authorizing...' : `Authorize ${selected.size} Device${selected.size !== 1 ? 's' : ''}`}
                </button>
              </div>
            </>
          )}
          {phase === PHASE.DONE && (
            <button onClick={onClose} style={S.btnPrimary}>Done</button>
          )}
        </div>
      </div>

      {/* Pulse animation for scanning phase */}
      <style>{`
        @keyframes setupPulse {
          0% { transform: scale(1); opacity: 0.3; }
          100% { transform: scale(1.4); opacity: 0; }
        }
      `}</style>
    </div>
  )
}
