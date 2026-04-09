import { useEffect, useRef } from 'react'
import { useSystemStore } from '../stores/systemStore'
import { useDeviceStore } from '../stores/deviceStore'
import { useEventStore } from '../stores/eventStore'
import { authFetch } from '../lib/apiAuth'

/**
 * Replaces useSSE — polls /api/live/all instead of holding a Waitress thread
 * with a long-lived SSE connection.
 *
 * The server's emitter thread populates _last_data with the same data it
 * would push via SSE. This endpoint returns it all in one JSON response,
 * freeing the thread immediately. Thread starvation is impossible.
 */

const BASE_POLL_MS = 2500
const MAX_POLL_MS = 15000  // max backoff on repeated failures
const MAX_FAIL_BEFORE_DISCONNECT = 3

export function useLivePolling() {
  const setConnected = useSystemStore(s => s.setConnected)
  const setStatus = useSystemStore(s => s.setStatus)
  const setServices = useSystemStore(s => s.setServices)
  const setDevices = useDeviceStore(s => s.setDevices)
  const setBleDevices = useDeviceStore(s => s.setBleDevices)
  const setRiskScores = useDeviceStore(s => s.setRiskScores)
  const setAirsnitch = useDeviceStore(s => s.setAirsnitch)
  const setMeshStatus = useDeviceStore(s => s.setMeshStatus)
  const fetchMutedSsids = useDeviceStore(s => s.fetchMutedSsids)
  const setAlerts = useEventStore(s => s.setAlerts)
  const setSignals = useEventStore(s => s.setSignals)
  const setProbes = useEventStore(s => s.setProbes)
  const setChains = useEventStore(s => s.setChains)
  const setNotes = useEventStore(s => s.setNotes)
  const setAgentFindings = useEventStore(s => s.setAgentFindings)
  const setP2pSessions = useEventStore(s => s.setP2pSessions)
  const setChannelStats = useEventStore(s => s.setChannelStats)
  const setHuntTelemetry = useEventStore(s => s.setHuntTelemetry)
  const setCrossProtocol = useEventStore(s => s.setCrossProtocol)
  const setAttackChains = useEventStore(s => s.setAttackChains)
  const setProbeIntel = useEventStore(s => s.setProbeIntel)
  const setBleClusters = useEventStore(s => s.setBleClusters)
  const setInvestigations = useEventStore(s => s.setInvestigations)

  const failCountRef = useRef(0)
  const timerRef = useRef(null)

  useEffect(() => {
    // Map SSE event names to store setters
    const handlers = {
      status: setStatus,
      devices: setDevices,
      ble_devices: setBleDevices,
      alerts: setAlerts,
      signals: setSignals,
      probes: setProbes,
      chains: setChains,
      services: setServices,
      notes_data: setNotes,
      agent_findings: setAgentFindings,
      p2p_sessions: setP2pSessions,
      risk_scores: setRiskScores,
      airsnitch: setAirsnitch,
      mesh_status: setMeshStatus,
      channel_stats: setChannelStats,
      hunt_telemetry: setHuntTelemetry,
      cross_protocol: setCrossProtocol,
      attack_chains_data: setAttackChains,
      probe_intel: setProbeIntel,
      ble_clusters: setBleClusters,
      investigations: setInvestigations,
    }

    let stopped = false

    function scheduleNext() {
      if (stopped) return
      // Exponential backoff on failures: 2.5s, 5s, 10s, 15s max
      const delay = Math.min(MAX_POLL_MS, BASE_POLL_MS * Math.pow(2, failCountRef.current))
      timerRef.current = setTimeout(poll, delay)
    }

    async function poll() {
      if (stopped) return
      try {
        const res = await authFetch('/api/live/all')
        if (!res.ok) {
          failCountRef.current++
          if (import.meta.env.DEV) console.warn(`[poll] /api/live/all returned ${res.status} (fail #${failCountRef.current})`)
          if (failCountRef.current >= MAX_FAIL_BEFORE_DISCONNECT) setConnected(false)
          scheduleNext()
          return
        }
        const data = await res.json()
        failCountRef.current = 0
        setConnected(true)

        // Distribute data to stores
        for (const [key, setter] of Object.entries(handlers)) {
          if (data[key] !== undefined) {
            try {
              setter(data[key])
            } catch (err) {
              if (import.meta.env.DEV) console.warn(`[poll] Failed to set ${key}:`, err.message)
            }
          }
        }
      } catch (err) {
        failCountRef.current++
        if (import.meta.env.DEV) console.warn(`[poll] fetch failed (fail #${failCountRef.current}):`, err.message)
        if (failCountRef.current >= MAX_FAIL_BEFORE_DISCONNECT) setConnected(false)
      }
      scheduleNext()
    }

    // Initial fetch of muted SSIDs
    fetchMutedSsids()

    // Manual refresh handler — clears timer and polls immediately
    function onRefresh() {
      clearTimeout(timerRef.current)
      poll()
    }
    window.addEventListener('aegis-refresh', onRefresh)

    // Start polling immediately
    poll()

    return () => {
      stopped = true
      clearTimeout(timerRef.current)
      window.removeEventListener('aegis-refresh', onRefresh)
    }
  }, []) // eslint-disable-line react-hooks/exhaustive-deps
}
