import { useState, useEffect, useRef } from 'react'
import { showToast } from '../ActionToast'
import { apiFetch } from '../../hooks/useApi'
import { downloadApiFile } from '../../lib/apiAuth'
import { useEventStore } from '../../stores/eventStore'
import * as PS from '../panelStyles'
import { ErrorBoundary } from './ErrorBoundary'
import { IngestModePhase } from './IngestModePhase'
import { HardwarePhase } from './HardwarePhase'
import { OUIPhase } from './OUIPhase'
import { EnvironmentPhase } from './EnvironmentPhase'
import { ChannelsPhase } from './ChannelsPhase'
import { PCAPUploadPhase } from './PCAPUploadPhase'
import { ScanIntroPhase } from './ScanIntroPhase'
import { ScanningPhase } from './ScanningPhase'
import { ReviewPhase } from './ReviewPhase'
import { DonePhase } from './DonePhase'
import { CollectionFocusPhase, PRESET_FILTERS } from './CollectionFocusPhase'
import { ResumePhase } from './ResumePhase'
import { IconCheck } from '../Icons'

const STEPS_LIVE = ['Mode', 'Hardware', 'OUI', 'Profile', 'Focus', 'Scan', 'Review', 'Done']
const STEPS_PCAP = ['Mode', 'OUI', 'Profile', 'Upload', 'Done']
const PHASE = { MODE_SELECT: -1, HARDWARE: 0, OUI: 1, ENVIRONMENT: 2, COLLECTION_FOCUS: 2.5, CHANNELS: 3, SCAN_INTRO: 4, SCANNING: 5, REVIEW: 6, DONE: 7, RESUME: 8 }
// Map internal phase to step index for the progress indicator
const phaseToStep = (p) => {
  if (p === -1) return 0      // MODE_SELECT → step 0
  if (p <= 2) return p + 1    // HARDWARE(0)→1, OUI(1)→2, ENVIRONMENT(2)→3
  if (p === 2.5) return 4     // COLLECTION_FOCUS → 4
  if (p <= 5) return 5        // CHANNELS/SCAN_INTRO/SCANNING → 5 (Scan)
  if (p === 6) return 6       // REVIEW → 6
  return 7                    // DONE → 7
}
const phaseToStepPcap = (p) => {
  if (p === -1) return 0
  if (p === 1) return 1
  if (p <= 2.5) return 2
  if (p === 3) return 3
  return 4
}

function summarizeAutoSetup(data) {
  if (data?.message) return data.message
  const firstWarning = data?.steps?.find(step => step?.status === 'warn')?.message
  if (firstWarning) return firstWarning
  const firstStep = data?.steps?.find(step => step?.message)?.message
  return firstStep || 'Hardware auto-setup completed'
}

export function SetupWizard({ onClose, onComplete }) {
  const [phase, setPhase] = useState(PHASE.MODE_SELECT)
  const [ingestMode, setIngestMode] = useState('live')
  const isPcap = ingestMode === 'pcap'

  // ── PCAP upload state ──
  const [pcapFile, setPcapFile] = useState(null)
  const [pcapUploading, setPcapUploading] = useState(false)
  const [pcapFiles, setPcapFiles] = useState([])
  const [pcapSelected, setPcapSelected] = useState(new Set())
  const [pcapReplaySpeed, setPcapReplaySpeed] = useState(0)
  const [pcapListLoading, setPcapListLoading] = useState(false)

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
  const [envPreview, setEnvPreview] = useState(null)

  // ── Collection focus state ──
  const [collectionPreset, setCollectionPreset] = useState('full_spectrum')
  const [collectionFilters, setCollectionFilters] = useState(
    () => JSON.parse(JSON.stringify(PRESET_FILTERS.full_spectrum))
  )

  const handleSelectPreset = (key) => {
    setCollectionPreset(key)
    if (key !== 'custom' && PRESET_FILTERS[key]) {
      setCollectionFilters(JSON.parse(JSON.stringify(PRESET_FILTERS[key])))
    }
  }
  const handleToggleFrameType = (key) => {
    setCollectionFilters(prev => ({
      ...prev,
      frame_types: { ...prev.frame_types, [key]: !prev.frame_types[key] },
    }))
  }
  const handleToggleDeviceClass = (key) => {
    setCollectionFilters(prev => ({
      ...prev,
      device_classes: { ...prev.device_classes, [key]: !prev.device_classes[key] },
    }))
  }
  const handleToggleBle = () => {
    setCollectionFilters(prev => ({ ...prev, ble_enabled: !prev.ble_enabled }))
  }

  const applyCollectionFilters = async () => {
    const payload = collectionPreset !== 'custom'
      ? { preset: collectionPreset }
      : collectionFilters
    const endpoint = collectionPreset !== 'custom'
      ? '/api/ingestion-preset/apply'
      : '/api/ingestion-filters'
    const method = collectionPreset !== 'custom' ? 'POST' : 'PATCH'
    const res = await apiFetch(endpoint, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }, { confirm: true, allowHttpError: true })
    if (!res || res.error) {
      showToast(res?.error || 'Failed to apply filters', 'error')
      return false
    }
    return true
  }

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

  // ── Replay status (PCAP done phase) ──
  const [replayStatus, setReplayStatus] = useState(null)
  const replayPollRef = useRef(null)

  // ── Save as mission state ──
  const [missionName, setMissionName] = useState('')
  const [missionSaving, setMissionSaving] = useState(false)
  const [missionSaved, setMissionSaved] = useState(false)

  // ── Check collection status on mount (restart re-arm) ──
  useEffect(() => {
    (async () => {
      const status = await apiFetch('/api/setup/collection-status', {}, { silent: true })
      if (status && status.setup_complete && !status.collection_armed) {
        setPhase(PHASE.RESUME)
      }
    })()
  }, [])

  // ── Ingest mode selection ──
  const selectIngestMode = async (mode) => {
    const previousMode = ingestMode
    setIngestMode(mode)
    const result = await apiFetch('/api/setup/ingest-mode', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode }),
    }, { confirm: true, allowHttpError: true })
    if (!result || result.error || result.ingest_mode !== mode) {
      setIngestMode(previousMode)
      showToast(result?.error || 'Failed to update ingest mode', 'error')
    }
  }

  const completeSetupStep = async (url, failureMessage) => {
    const result = await apiFetch(url, { method: 'POST' }, { confirm: true, allowHttpError: true })
    if (!result || result.error) {
      showToast(result?.error || failureMessage, 'error')
      return false
    }
    return true
  }

  const exportReplayAlerts = async () => {
    if (!replayStatus?.finished) return
    const after = replayStatus.start_time ? `&after=${replayStatus.start_time}` : ''
    try {
      await downloadApiFile(`/api/export/alerts?format=csv${after}`, 'aegis6_alerts.csv')
    } catch {
      showToast('Failed to export alerts CSV', 'error')
    }
  }

  const exportReplaySignals = async () => {
    if (!replayStatus?.finished) return
    const after = replayStatus.start_time ? `?after=${replayStatus.start_time}` : ''
    try {
      await downloadApiFile(`/api/export/csv${after}`, 'aegis6_signals.csv')
    } catch {
      showToast('Failed to export signals CSV', 'error')
    }
  }

  // ── PCAP file operations ──
  const loadPcapList = async () => {
    setPcapListLoading(true)
    const data = await apiFetch('/api/pcap/list')
    if (data?.files) {
      setPcapFiles(data.files)
      if (pcapSelected.size === 0 && data.files.length > 0) {
        const wifiFiles = data.files.filter(f => f.has_wifi !== false)
        setPcapSelected(new Set(wifiFiles.length > 0 ? wifiFiles.map(f => f.filename) : [data.files[0].filename]))
      }
    }
    setPcapListLoading(false)
  }

  const uploadPcap = async () => {
    if (!pcapFile) return
    setPcapUploading(true)
    const formData = new FormData()
    formData.append('file', pcapFile)
    const data = await apiFetch('/api/pcap/upload', { method: 'POST', body: formData }, {
      retries: 1,
      allowHttpError: true,
    })
    if (data?.status === 'ok') {
      const fileEntry = {
        filename: data.filename, size_kb: data.size_kb,
        has_wifi: data.has_wifi, has_ethernet: data.has_ethernet,
        warning: data.warning, packets_sampled: data.packets_sampled,
        wifi_frames: data.wifi_frames,
      }
      setPcapFiles(prev => [...prev, fileEntry])
      if (data.has_wifi !== false) {
        setPcapSelected(prev => new Set([...prev, data.filename]))
      }
      setPcapFile(null)
      if (data.warning) {
        showToast(data.warning, 'warning')
      } else {
        showToast(`Uploaded ${data.filename} (${data.size_kb} KB)`)
      }
    } else {
      showToast(data?.error || 'Upload failed', 'error')
    }
    setPcapUploading(false)
  }

  const deletePcap = async (filename) => {
    const data = await apiFetch('/api/pcap/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename }),
    }, { confirm: true, allowHttpError: true })
    if (data?.status === 'ok') {
      setPcapFiles(prev => prev.filter(f => f.filename !== filename))
      setPcapSelected(prev => { const next = new Set(prev); next.delete(filename); return next })
      showToast(`Deleted ${filename}`)
    } else {
      showToast(data?.error || 'Delete failed', 'error')
    }
  }

  const deleteAllPcaps = async () => {
    const data = await apiFetch('/api/pcap/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ all: true }),
    }, { confirm: true, allowHttpError: true })
    if (data?.status === 'ok') {
      setPcapFiles([])
      setPcapSelected(new Set())
      await apiFetch('/api/events/clear', { method: 'POST' }, { confirm: true })
      useEventStore.getState().clearAll()
      showToast(`Cleared ${data.deleted} file${data.deleted !== 1 ? 's' : ''}`)
    } else {
      showToast(data?.error || 'Failed to clear PCAP files', 'error')
    }
  }

  const handleTogglePcapSelect = (filenameOrSet) => {
    if (filenameOrSet instanceof Set) {
      setPcapSelected(filenameOrSet)
    } else {
      setPcapSelected(prev => {
        const next = new Set(prev)
        if (next.has(filenameOrSet)) next.delete(filenameOrSet)
        else next.add(filenameOrSet)
        return next
      })
    }
  }

  const finishPcapSetup = async () => {
    if (pcapSelected.size === 0) return
    const selectedFiles = pcapFiles.filter(f => pcapSelected.has(f.filename)).map(f => f.filename)
    if (selectedFiles.length === 0) return
    await apiFetch('/api/events/clear', { method: 'POST' }, { confirm: true })
    useEventStore.getState().clearAll()
    const modeRes = await apiFetch('/api/setup/ingest-mode', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'pcap' }),
    }, { confirm: true, allowHttpError: true })
    if (!modeRes || modeRes.error) {
      showToast(modeRes?.error || 'Failed to set ingest mode', 'error')
      return
    }
    const replayRes = await apiFetch('/api/pcap/replay/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filenames: selectedFiles, speed: pcapReplaySpeed, loop: false }),
    }, { confirm: true, allowHttpError: true })
    if (!replayRes || replayRes.status === 'error' || replayRes.error) {
      showToast(replayRes?.message || replayRes?.error || 'Failed to start replay', 'error')
      return
    }
    const completed = await completeSetupStep('/api/setup/complete', 'Failed to finalize setup')
    if (!completed) {
      return
    }
    setPhase(PHASE.DONE)
    onComplete?.()
  }

  // ── Hardware detection ──
  useEffect(() => { if (ingestMode === 'live' && phase === PHASE.HARDWARE) detectHardware() }, [phase])

  const detectHardware = async (retries = 3) => {
    setHwLoading(true)
    setHwMsg('')
    for (let attempt = 0; attempt <= retries; attempt++) {
      const data = await apiFetch('/api/setup/detect', {}, { retries: 0, silent: true })
      if (data) {
        setHwDetected(data)
        setHwLoading(false)
        return
      }
      if (attempt < retries) await new Promise(r => setTimeout(r, 2000))
    }
    setHwMsg('Hardware detection failed — check server connection and try again.')
    setHwLoading(false)
  }

  const autoConfigureHw = async () => {
    setHwLoading(true)
    setHwMsg('Configuring hardware...')
    const data = await apiFetch('/api/hardware/auto_setup', { method: 'POST' }, {
      retries: 1,
      confirm: true,
      allowHttpError: true,
    })
    if (data?.success) {
      setHwMsg(summarizeAutoSetup(data))
      setHwConfigured(true)
    } else if (data) {
      setHwConfigured(false)
      setHwMsg(summarizeAutoSetup(data))
      showToast(summarizeAutoSetup(data), 'warning')
    } else {
      setHwConfigured(false)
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
    const data = await apiFetch('/api/system/oui/download', { method: 'POST' }, {
      retries: 1,
      confirm: true,
      allowHttpError: true,
    })
    if (data?.status === 'ok') {
      showToast(data.message || 'OUI database downloaded')
      await checkOui()
    } else {
      showToast(data?.error || 'OUI download failed', 'error')
    }
    setOuiDownloading(false)
  }

  // ── Environment preview ──
  useEffect(() => {
    if (phase !== PHASE.ENVIRONMENT) return
    let cancelled = false
    apiFetch(`/api/thresholds/preview?env=${envProfile}`).then(d => {
      if (!cancelled && d?.thresholds) {
        // API returns {key: {value, default, source, changed}} dict — convert to array
        const arr = Array.isArray(d.thresholds)
          ? d.thresholds
          : Object.entries(d.thresholds).map(([k, v]) => ({ key: k, effective: v.value, default: v.default, ...v }))
        const changed = arr.filter(t => t.effective !== t.default)
        const lowered = changed.filter(t => t.effective < t.default)
        const raised = changed.filter(t => t.effective > t.default)
        setEnvPreview({ total: arr.length, changed: changed.length, lowered: lowered.length, raised: raised.length })
      }
    }).catch(() => {
      // Ignore errors on threshold preview — optional feature
    })
    return () => { cancelled = true }
  }, [envProfile, phase])

  // ── Environment profile ──
  const applyEnvironment = async () => {
    setEnvApplying(true)
    const data = await apiFetch('/api/infrastructure/environment', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ profile: envProfile }),
    }, { confirm: true, allowHttpError: true })
    setEnvApplying(false)
    if (data?.status === 'ok') {
      setEnvApplied(true)
      showToast(`${envProfile.replace('_', ' ')} profile applied`)
      return true
    }
    showToast(data?.error || 'Failed to apply profile', 'error')
    return false
  }

  // ── Channels ──
  const loadChannels = async () => {
    setChannelLoading(true)
    const data = await apiFetch('/api/infrastructure/channels')
    if (data) setChannelData(data)
    setChannelLoading(false)
  }

  useEffect(() => { if (phase === PHASE.CHANNELS && !isPcap) loadChannels() }, [phase])
  useEffect(() => { if (phase === PHASE.CHANNELS && isPcap) loadPcapList() }, [phase])

  // ── Replay status polling ──
  useEffect(() => {
    if (phase !== PHASE.DONE || !isPcap) return
    const poll = async () => {
      const s = await apiFetch('/api/pcap/replay/status')
      if (s) setReplayStatus(s)
    }
    poll()
    replayPollRef.current = setInterval(poll, 2000)
    return () => clearInterval(replayPollRef.current)
  }, [phase, isPcap])

  // ── Scanning polling ──
  // Local timer keeps the progress bar moving even when API polls fail
  // (e.g., Waitress thread starvation from SSE connections)
  const fetchingResultsRef = useRef(false)
  const scanStartRef = useRef(null)
  const durationRef = useRef(duration)
  useEffect(() => {
    if (phase !== PHASE.SCANNING) return
    fetchingResultsRef.current = false
    scanStartRef.current = Date.now() / 1000
    durationRef.current = duration

    // Tick every second: advance elapsed locally, poll server for device count + active status
    let pollFailCount = 0
    let calibrated = false
    const tick = async () => {
      // Always advance elapsed from local clock
      const localElapsed = Date.now() / 1000 - scanStartRef.current
      setProgress(prev => ({ ...prev, elapsed: Math.min(localElapsed, durationRef.current) }))

      // Poll server for device count and completion
      const pollStart = Date.now()
      const data = await apiFetch('/api/infrastructure/learn/status', {}, { retries: 0, silent: true })
      if (data) {
        pollFailCount = 0
        // Calibrate local clock to server elapsed ONCE, only if round-trip was fast (< 5s)
        const rtt = (Date.now() - pollStart) / 1000
        if (!calibrated && data.elapsed > 0 && rtt < 5) {
          scanStartRef.current = Date.now() / 1000 - data.elapsed
          calibrated = true
        }
        setProgress(prev => ({ ...prev, devices_found: data.devices_found ?? prev.devices_found }))
        if (data.duration) { setDuration(data.duration); durationRef.current = data.duration }
        if (!data.active && !fetchingResultsRef.current) {
          fetchingResultsRef.current = true
          clearInterval(pollRef.current)
          await fetchResults()
        }
      } else {
        pollFailCount++
      }

      // Scan duration reached — if API confirmed completion OR polls keep failing, fetch results
      if (localElapsed >= durationRef.current && !fetchingResultsRef.current) {
        // Give server a few seconds past duration to respond, then force transition
        if ((data && !data.active) || pollFailCount >= 5) {
          fetchingResultsRef.current = true
          clearInterval(pollRef.current)
          await fetchResults()
        }
      }
    }
    pollRef.current = setInterval(tick, 1000)
    tick()
    return () => clearInterval(pollRef.current)
  }, [phase])

  // ── Scan operations ──
  const startLearning = async () => {
    const data = await apiFetch('/api/infrastructure/learn/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ duration }),
    }, { confirm: true, allowHttpError: true })
    if (data?.status === 'learning') {
      setPhase(PHASE.SCANNING)
    } else {
      showToast(data?.error || 'Failed to start scan', 'error')
    }
  }

  const stopEarly = async () => {
    if (fetchingResultsRef.current) return
    fetchingResultsRef.current = true
    clearInterval(pollRef.current)
    await apiFetch('/api/infrastructure/learn/stop', { method: 'POST' }, {
      confirm: true,
      allowHttpError: true,
      silent: true,
    })
    await fetchResults()
  }

  const fetchResults = async () => {
    let data = null, chData = null
    for (let attempt = 0; attempt < 5; attempt++) {
      if (attempt > 0) await new Promise(r => setTimeout(r, 2000 * attempt))
      const [d, ch] = await Promise.all([
        apiFetch('/api/infrastructure/learn/results', {}, { retries: 0, silent: true }),
        apiFetch('/api/infrastructure/channels', {}, { retries: 0, silent: true }),
      ])
      if (ch) chData = ch
      if (d) { data = d; break }
    }
    if (chData) setChannelData(chData)
    if (data) {
      setGroups(data.groups || [])
      setTotalSeen(data.total_seen || 0)
      setThreatFlags(data.threat_flags || [])
      setPostureSummary(data.posture_summary || null)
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
    } else {
      showToast('Could not load scan results — server may be overloaded. Try refreshing.', 'error')
      fetchingResultsRef.current = false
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
    }, { confirm: true, allowHttpError: true })
    if (data?.error) {
      setApproving(false)
      showToast(data.error, 'error')
      return
    }
    if (data) {
      showToast(`Authorized ${data.approved} device${data.approved !== 1 ? 's' : ''}`)
    } else {
      setApproving(false)
      showToast('Approval failed', 'error')
      return
    }
    setApproving(false)
    const hardwareDone = await completeSetupStep('/api/setup/complete', 'Failed to finalize hardware setup')
    if (!hardwareDone) return
    const infraDone = await completeSetupStep('/api/infrastructure/complete-setup', 'Failed to finalize infrastructure setup')
    if (!infraDone) return
    setPhase(PHASE.DONE)
    onComplete?.()
  }

  const skipSetup = () => onClose()

  const finishDone = async () => {
    const hardwareDone = await completeSetupStep('/api/setup/complete', 'Failed to finalize hardware setup')
    if (!hardwareDone) return
    const infraDone = await completeSetupStep('/api/infrastructure/complete-setup', 'Failed to finalize infrastructure setup')
    if (!infraDone) return
    onClose()
  }

  const saveMission = async () => {
    if (!missionName.trim()) return
    setMissionSaving(true)
    const data = await apiFetch('/api/infrastructure/save-mission', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: missionName.trim(), description: `Setup wizard — ${envProfile} profile` }),
    }, { confirm: true, allowHttpError: true })
    if (data?.status === 'ok') {
      setMissionSaved(true)
      showToast(`Mission "${missionName}" saved`)
    } else {
      showToast(data?.error || 'Failed to save mission', 'error')
    }
    setMissionSaving(false)
  }

  // ── Escape to close ──
  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape' && phase !== PHASE.SCANNING) onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose, phase])

  const pct = duration > 0 ? Math.min(100, (progress.elapsed / duration) * 100) : 0
  const stableCount = groups.reduce((a, g) => a + g.devices.length, 0)
  const STEPS = isPcap ? STEPS_PCAP : STEPS_LIVE
  const stepIdx = isPcap ? phaseToStepPcap(phase) : phaseToStep(phase)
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
                  color: i <= stepIdx ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  border: i > stepIdx ? '1px solid var(--aegis-border)' : 'none',
                  transition: 'all 0.3s', flexShrink: 0,
                }}>
                  {i < stepIdx ? <IconCheck size={14} /> : i + 1}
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
          <ErrorBoundary>
            {phase === PHASE.MODE_SELECT && (
              <IngestModePhase
                ingestMode={ingestMode}
                onSelectMode={async (mode) => {
                  setIngestMode(mode)
                  await selectIngestMode(mode)
                }}
              />
            )}

            {phase === PHASE.HARDWARE && (
              <HardwarePhase
                hwDetected={hwDetected}
                hwLoading={hwLoading}
                hwConfigured={hwConfigured}
                hwMsg={hwMsg}
                onRetryDetect={detectHardware}
                onAutoConfig={autoConfigureHw}
              />
            )}

            {phase === PHASE.OUI && (
              <OUIPhase
                ouiStatus={ouiStatus}
                ouiDownloading={ouiDownloading}
                onDownload={downloadOui}
              />
            )}

            {phase === PHASE.ENVIRONMENT && (
              <EnvironmentPhase
                envProfile={envProfile}
                envApplying={envApplying}
                envApplied={envApplied}
                envPreview={envPreview}
                onSelectProfile={setEnvProfile}
                onApply={applyEnvironment}
              />
            )}

            {phase === PHASE.COLLECTION_FOCUS && (
              <CollectionFocusPhase
                selectedPreset={collectionPreset}
                filters={collectionFilters}
                onSelectPreset={handleSelectPreset}
                onToggleFrameType={handleToggleFrameType}
                onToggleDeviceClass={handleToggleDeviceClass}
                onToggleBle={handleToggleBle}
              />
            )}

            {phase === PHASE.RESUME && (
              <ResumePhase onArmed={() => onComplete?.()} />
            )}

            {phase === PHASE.CHANNELS && !isPcap && (
              <ChannelsPhase
                channelData={channelData}
                channelLoading={channelLoading}
              />
            )}

            {phase === PHASE.CHANNELS && isPcap && (
              <PCAPUploadPhase
                pcapFiles={pcapFiles}
                pcapFile={pcapFile}
                pcapSelected={pcapSelected}
                pcapUploading={pcapUploading}
                pcapListLoading={pcapListLoading}
                pcapReplaySpeed={pcapReplaySpeed}
                onFileSelect={setPcapFile}
                onUpload={uploadPcap}
                onDelete={deletePcap}
                onDeleteAll={deleteAllPcaps}
                onToggleSelect={handleTogglePcapSelect}
                onSetReplaySpeed={setPcapReplaySpeed}
              />
            )}

            {phase === PHASE.SCAN_INTRO && (
              <ScanIntroPhase
                duration={duration}
                onDurationChange={setDuration}
              />
            )}

            {phase === PHASE.SCANNING && (
              <ScanningPhase
                progress={progress}
                duration={duration}
              />
            )}

            {phase === PHASE.REVIEW && (
              <ReviewPhase
                groups={groups}
                selected={selected}
                expandedGroups={expandedGroups}
                threatFlags={threatFlags}
                postureSummary={postureSummary}
                totalSeen={totalSeen}
                channelData={channelData}
                onToggleGroup={toggleGroup}
                onToggleDevice={toggleDevice}
                onToggleExpand={toggleExpand}
                onSelectAll={() => {
                  const all = new Set()
                  groups.forEach(g => g.devices.forEach(d => all.add(d.bssid)))
                  setSelected(all)
                }}
                onClearAll={() => setSelected(new Set())}
              />
            )}

            {phase === PHASE.DONE && (
              <DonePhase
                isPcap={isPcap}
                missionName={missionName}
                missionSaving={missionSaving}
                missionSaved={missionSaved}
                replayStatus={replayStatus}
                onExportAlerts={exportReplayAlerts}
                onExportSignals={exportReplaySignals}
                onMissionNameChange={setMissionName}
                onSaveMission={saveMission}
                filterSummary={collectionFilters ? {
                  frameTypes: Object.entries(collectionFilters.frame_types || {}).filter(([, v]) => v).map(([k]) => k).join(', ') || 'None',
                  deviceClasses: Object.entries(collectionFilters.device_classes || {}).filter(([, v]) => v).map(([k]) => k).join(', ') || 'None',
                  ble: collectionFilters.ble_enabled,
                } : null}
              />
            )}
          </ErrorBoundary>
        </div>

        {/* ── Footer actions ── */}
        <div style={{
          display: 'flex', justifyContent: (phase === PHASE.REVIEW) ? 'space-between' : 'flex-end',
          alignItems: 'center', gap: 8,
          padding: '12px 24px', borderTop: '1px solid var(--aegis-border)',
        }}>
          {phase === PHASE.MODE_SELECT && (
            <>
              <button onClick={skipSetup} style={PS.btnGhost}>Skip for Now</button>
              <button onClick={() => {
                if (isPcap) setPhase(PHASE.OUI)
                else setPhase(PHASE.HARDWARE)
              }} style={PS.btnPrimary}>Next</button>
            </>
          )}
          {phase === PHASE.HARDWARE && (
            <>
              <button onClick={() => setPhase(PHASE.MODE_SELECT)} style={PS.btnGhost}>Back</button>
              <div style={{ display: 'flex', gap: 8 }}>
                {!isPcap && hwDetected && !hwConfigured && (
                  <button onClick={autoConfigureHw} disabled={hwLoading} style={{
                    ...PS.btnGhost, color: 'var(--aegis-text)', opacity: hwLoading ? 0.6 : 1,
                  }}>{hwLoading ? 'Configuring...' : 'Auto-Configure'}</button>
                )}
                {!isPcap && !hwDetected && !hwLoading && (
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
              <button onClick={() => setPhase(isPcap ? PHASE.MODE_SELECT : PHASE.HARDWARE)} style={PS.btnGhost}>Back</button>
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
                <button onClick={async () => { const next = isPcap ? PHASE.CHANNELS : PHASE.COLLECTION_FOCUS; if (!envApplied) { const ok = await applyEnvironment(); if (ok) setPhase(next) } else { setPhase(next) } }} style={PS.btnPrimary}>
                  {isPcap ? 'Next — Upload PCAP' : 'Next — Collection Focus'}
                </button>
              </div>
            </>
          )}
          {phase === PHASE.COLLECTION_FOCUS && (
            <>
              <button onClick={() => setPhase(PHASE.ENVIRONMENT)} style={PS.btnGhost}>Back</button>
              <button onClick={async () => { const ok = await applyCollectionFilters(); if (ok) setPhase(PHASE.SCAN_INTRO) }} style={PS.btnPrimary}>
                Next
              </button>
            </>
          )}
          {phase === PHASE.CHANNELS && isPcap && (
            <>
              <button onClick={() => setPhase(PHASE.ENVIRONMENT)} style={PS.btnGhost}>Back</button>
              <button onClick={finishPcapSetup} disabled={pcapSelected.size === 0} style={{
                ...PS.btnPrimary,
                opacity: pcapSelected.size > 0 ? 1 : 0.5,
                cursor: pcapSelected.size > 0 ? 'pointer' : 'not-allowed',
              }}>
                {pcapSelected.size <= 1 ? 'Start Replay & Finish' : `Replay ${pcapSelected.size} Files & Finish`}
              </button>
            </>
          )}
          {phase === PHASE.CHANNELS && !isPcap && (
            <>
              <button onClick={() => setPhase(PHASE.COLLECTION_FOCUS)} style={PS.btnGhost}>Back</button>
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
              <button onClick={() => setPhase(PHASE.COLLECTION_FOCUS)} style={PS.btnGhost}>Back</button>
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
    </div>
  )
}
