import { useState, useEffect, useCallback, useRef } from 'react'
import { showToast } from './ActionToast'
import { apiFetch } from '../hooks/useApi'

/**
 * SetupWizard — User-initiated baseline learning flow.
 *
 * Flow:
 *   1. User clicks "Start Learning" → system observes environment for N seconds
 *   2. Progress bar shows elapsed time + device count
 *   3. Results grouped by vendor/SSID (mesh APs cluster together)
 *   4. User reviews groups and checks which to authorize
 *   5. User clicks "Approve Selected" → only checked BSSIDs are whitelisted
 *
 * Key design: NOTHING is auto-authorized. The user must explicitly approve
 * each group to avoid baselining attacker infrastructure.
 */

const PHASE = { INTRO: 'intro', LEARNING: 'learning', REVIEW: 'review', DONE: 'done' }

export function SetupWizard({ onClose, onComplete }) {
  const [phase, setPhase] = useState(PHASE.INTRO)
  const [duration, setDuration] = useState(120)
  const [progress, setProgress] = useState({ elapsed: 0, devices_found: 0 })
  const [groups, setGroups] = useState([])
  const [totalSeen, setTotalSeen] = useState(0)
  const [selected, setSelected] = useState(new Set()) // BSSIDs to approve
  const [approving, setApproving] = useState(false)
  const pollRef = useRef(null)

  // Poll learning status
  useEffect(() => {
    if (phase !== PHASE.LEARNING) return
    const poll = async () => {
      const data = await apiFetch('/api/baseline/status')
      if (!data) return
      setProgress(data)
      if (!data.active) {
        // Learning finished naturally
        clearInterval(pollRef.current)
        await fetchResults()
      }
    }
    pollRef.current = setInterval(poll, 1000)
    poll()
    return () => clearInterval(pollRef.current)
  }, [phase])

  const startLearning = async () => {
    const data = await apiFetch('/api/baseline/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ duration }),
    })
    if (data?.status === 'learning') {
      setPhase(PHASE.LEARNING)
    } else {
      showToast(data?.error || 'Failed to start learning', 'error')
    }
  }

  const stopEarly = async () => {
    clearInterval(pollRef.current)
    await apiFetch('/api/baseline/stop', { method: 'POST' })
    await fetchResults()
  }

  const fetchResults = async () => {
    const data = await apiFetch('/api/baseline/results')
    if (data) {
      setGroups(data.groups || [])
      setTotalSeen(data.total_seen || 0)
      // Pre-select all devices by default (user can uncheck suspicious ones)
      const allBssids = new Set()
      for (const g of (data.groups || [])) {
        for (const d of g.devices) {
          allBssids.add(d.bssid)
        }
      }
      setSelected(allBssids)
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

  const approveSelected = async () => {
    if (selected.size === 0) {
      showToast('No devices selected', 'error')
      return
    }
    setApproving(true)
    const data = await apiFetch('/api/baseline/approve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bssids: [...selected] }),
    })
    if (data) {
      showToast(`Authorized ${data.approved} devices`)
      // Mark setup complete
      await apiFetch('/api/baseline/complete-setup', { method: 'POST' })
      setPhase(PHASE.DONE)
      onComplete?.()
    } else {
      showToast('Approval failed', 'error')
    }
    setApproving(false)
  }

  const skipSetup = async () => {
    await apiFetch('/api/baseline/complete-setup', { method: 'POST' })
    onClose()
  }

  // Escape to close
  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape' && phase !== PHASE.LEARNING) onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose, phase])

  const pct = duration > 0 ? Math.min(100, (progress.elapsed / duration) * 100) : 0

  return (
    <div style={{
      position: 'fixed', inset: 0, zIndex: 9999,
      background: 'rgba(0,0,0,0.6)', display: 'flex', alignItems: 'center', justifyContent: 'center',
    }} onClick={phase !== PHASE.LEARNING ? onClose : undefined} role="dialog" aria-modal="true" aria-label="Setup Wizard">
      <div className="w-full max-w-2xl max-h-[85vh] overflow-auto rounded-lg"
           style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}
           onClick={e => e.stopPropagation()}>

        {/* Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b" style={{ borderColor: 'var(--aegis-border)' }}>
          <span className="text-sm font-bold" style={{ color: 'var(--aegis-text)' }}>
            {phase === PHASE.INTRO && 'Infrastructure Setup'}
            {phase === PHASE.LEARNING && 'Scanning Environment...'}
            {phase === PHASE.REVIEW && 'Review Discovered Infrastructure'}
            {phase === PHASE.DONE && 'Setup Complete'}
          </span>
          {phase !== PHASE.LEARNING && (
            <button onClick={onClose} className="px-2 py-0.5 rounded text-xs"
                    style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>Close</button>
          )}
        </div>

        <div className="p-4 space-y-4">
          {/* ── INTRO ── */}
          {phase === PHASE.INTRO && (
            <>
              <p className="text-xs leading-relaxed" style={{ color: 'var(--aegis-text)' }}>
                Before Aegis-6 can detect rogue devices, it needs to know which access points
                are <strong>your</strong> legitimate infrastructure.
              </p>
              <p className="text-xs leading-relaxed" style={{ color: 'var(--aegis-muted)' }}>
                The system will listen for {duration} seconds, then show you every AP it found.
                You choose which ones to authorize. Nothing is whitelisted automatically.
              </p>
              <div className="flex items-center gap-3">
                <label className="text-xs" style={{ color: 'var(--aegis-muted)' }}>Scan duration:</label>
                <select value={duration} onChange={e => setDuration(Number(e.target.value))}
                        className="px-2 py-1 rounded border text-xs"
                        style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}>
                  <option value={60}>60 seconds</option>
                  <option value={120}>2 minutes</option>
                  <option value={300}>5 minutes</option>
                  <option value={600}>10 minutes</option>
                </select>
              </div>
              <div className="rounded p-3" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                <div className="text-[10px] font-bold mb-1" style={{ color: 'var(--aegis-warning)' }}>Security Note</div>
                <p className="text-[10px] leading-relaxed" style={{ color: 'var(--aegis-muted)' }}>
                  Only run this when you trust your environment. If an attacker is already
                  nearby, their devices will appear in the results. Review each group carefully
                  before approving. When in doubt, leave it unchecked.
                </p>
              </div>
              <div className="flex gap-2 justify-end">
                <button onClick={skipSetup} className="px-3 py-1.5 rounded text-xs"
                        style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
                  Skip for Now
                </button>
                <button onClick={startLearning} className="px-4 py-1.5 rounded text-xs font-bold"
                        style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
                  Start Scanning
                </button>
              </div>
            </>
          )}

          {/* ── LEARNING ── */}
          {phase === PHASE.LEARNING && (
            <>
              <div className="space-y-2">
                <div className="flex justify-between text-xs" style={{ color: 'var(--aegis-text)' }}>
                  <span>Listening for access points...</span>
                  <span>{Math.round(progress.elapsed)}s / {duration}s</span>
                </div>
                <div className="w-full rounded-full h-2" style={{ background: 'var(--aegis-bg)' }}>
                  <div className="h-2 rounded-full transition-all" style={{
                    width: `${pct}%`, background: 'var(--aegis-accent)',
                  }} />
                </div>
                <div className="text-center text-lg font-bold" style={{ color: 'var(--aegis-text)' }}>
                  {progress.devices_found} devices found
                </div>
              </div>
              <div className="flex justify-end">
                <button onClick={stopEarly} className="px-3 py-1.5 rounded text-xs"
                        style={{ color: 'var(--aegis-warning)', border: '1px solid var(--aegis-border)' }}>
                  Stop Early & Review
                </button>
              </div>
            </>
          )}

          {/* ── REVIEW ── */}
          {phase === PHASE.REVIEW && (
            <>
              <div className="flex justify-between text-xs" style={{ color: 'var(--aegis-muted)' }}>
                <span>Found {totalSeen} devices, {groups.reduce((a, g) => a + g.devices.length, 0)} stable enough to authorize</span>
                <span>{selected.size} selected</span>
              </div>

              {groups.length === 0 ? (
                <div className="text-center py-8 text-xs" style={{ color: 'var(--aegis-muted)' }}>
                  No stable access points found. Try a longer scan duration or move closer to your infrastructure.
                </div>
              ) : (
                <div className="space-y-2">
                  {groups.map((group, gi) => {
                    const groupBssids = group.devices.map(d => d.bssid)
                    const allChecked = groupBssids.every(b => selected.has(b))
                    const someChecked = groupBssids.some(b => selected.has(b))
                    return (
                      <div key={gi} className="rounded" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                        {/* Group header */}
                        <div className="flex items-center gap-2 px-3 py-2 cursor-pointer"
                             onClick={() => toggleGroup(group)}>
                          <input type="checkbox" checked={allChecked}
                                 ref={el => { if (el) el.indeterminate = someChecked && !allChecked }}
                                 onChange={() => toggleGroup(group)}
                                 className="cursor-pointer" />
                          <div className="flex-1">
                            <span className="text-xs font-bold" style={{ color: 'var(--aegis-text)' }}>
                              {group.ssid || '<Hidden SSID>'}
                            </span>
                            <span className="text-[10px] ml-2" style={{ color: 'var(--aegis-muted)' }}>
                              {group.vendor || group.oui} · {group.devices.length} AP{group.devices.length !== 1 ? 's' : ''}
                            </span>
                          </div>
                        </div>
                        {/* Individual devices */}
                        <div className="px-3 pb-2 space-y-0.5">
                          {group.devices.map(dev => (
                            <div key={dev.bssid} className="flex items-center gap-2 pl-4">
                              <input type="checkbox" checked={selected.has(dev.bssid)}
                                     onChange={() => toggleDevice(dev.bssid)}
                                     className="cursor-pointer" />
                              <span className="text-[10px] font-mono" style={{ color: 'var(--aegis-text)' }}>
                                {dev.bssid}
                              </span>
                              <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                                ch{dev.channels.join(',')} · {dev.security || 'Open'} · {dev.beacon_count} beacons
                                {dev.he_capable && ' · WiFi 6'}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}

              <div className="flex gap-2 justify-between">
                <button onClick={() => { setPhase(PHASE.INTRO) }}
                        className="px-3 py-1.5 rounded text-xs"
                        style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
                  Rescan
                </button>
                <div className="flex gap-2">
                  <button onClick={skipSetup} className="px-3 py-1.5 rounded text-xs"
                          style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
                    Skip
                  </button>
                  <button onClick={approveSelected} disabled={approving || selected.size === 0}
                          className="px-4 py-1.5 rounded text-xs font-bold"
                          style={{
                            background: selected.size > 0 ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                            color: '#fff',
                            opacity: approving ? 0.6 : 1,
                          }}>
                    {approving ? 'Approving...' : `Authorize ${selected.size} Device${selected.size !== 1 ? 's' : ''}`}
                  </button>
                </div>
              </div>
            </>
          )}

          {/* ── DONE ── */}
          {phase === PHASE.DONE && (
            <>
              <div className="text-center py-6">
                <div className="text-2xl mb-2">Done</div>
                <p className="text-xs" style={{ color: 'var(--aegis-text)' }}>
                  Your infrastructure has been authorized. Aegis-6 will now focus
                  alerts on unknown and suspicious devices.
                </p>
              </div>
              <div className="flex justify-end">
                <button onClick={onClose} className="px-4 py-1.5 rounded text-xs font-bold"
                        style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
                  Close
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
