import { useEffect, useRef } from 'react'
import { useSystemStore } from '../stores/systemStore'
import { useDeviceStore } from '../stores/deviceStore'
import { useEventStore } from '../stores/eventStore'
import { authFetch, buildEventStreamUrl } from '../lib/apiAuth'

const BASE_DELAY = 1000
const MAX_DELAY = 30000
const KEEPALIVE_TIMEOUT = 45000 // server sends keepalive every 30s

export function useSSE() {
  const esRef = useRef(null)
  const retryRef = useRef(0)
  const keepaliveTimer = useRef(null)
  const handlersRef = useRef({}) // stored references for cleanup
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

  useEffect(() => {
    // Fetch initial data immediately so the UI isn't empty
    const fetchInitial = async () => {
      const fetches = [
        ['/api/system/status', setStatus],
        ['/api/system/services', setServices],
        ['/api/devices', setDevices],
        ['/api/ble_devices', setBleDevices],
        ['/api/alerts', setAlerts],
        ['/api/risk/top', setRiskScores],
        ['/api/probes', setProbes],
        ['/api/chains', setChains],
        ['/api/notes', setNotes],
        ['/api/signals', setSignals],
        ['/api/mesh/status', setMeshStatus],
        ['/api/airsnitch/seq_tracker', setAirsnitch],
        ['/api/channels/stats', setChannelStats],
      ]
      await Promise.allSettled(
        fetches.map(async ([url, setter]) => {
          try {
            const res = await authFetch(url)
            if (res.ok) {
              const json = await res.json()
              // Paginated endpoints wrap arrays in {data: [...], pagination: {...}}
              // SSE pushes raw arrays — normalize so stores always get arrays
              setter(Array.isArray(json) ? json : (json.data ?? json))
            } else {
              if (import.meta.env.DEV) console.warn(`[useSSE] ${url} returned ${res.status}`)
            }
          } catch (err) {
            if (import.meta.env.DEV) console.warn(`[useSSE] ${url} fetch failed: ${err.message}`)
          }
        })
      )
    }
    fetchInitial()

    // Fetch muted SSIDs for inline badges
    fetchMutedSsids()

    function resetKeepaliveTimer() {
      clearTimeout(keepaliveTimer.current)
      keepaliveTimer.current = setTimeout(() => {
        // No data received within timeout — connection is stale
        if (import.meta.env.DEV) console.warn('[useSSE] Keepalive timeout — reconnecting')
        esRef.current?.close()
        setConnected(false)
        scheduleReconnect()
      }, KEEPALIVE_TIMEOUT)
    }

    function scheduleReconnect() {
      const delay = Math.min(MAX_DELAY, BASE_DELAY * Math.pow(2, retryRef.current))
      retryRef.current += 1
      if (import.meta.env.DEV) console.log(`[useSSE] Reconnecting in ${delay}ms (attempt ${retryRef.current})`)
      setTimeout(connect, delay)
    }

    // Then connect SSE for real-time updates
    function connect() {
      const es = new EventSource(buildEventStreamUrl('/api/stream'))
      esRef.current = es

      es.onopen = () => {
        setConnected(true)
        retryRef.current = 0 // reset backoff on successful connect
        resetKeepaliveTimer()
      }
      es.onerror = () => {
        setConnected(false)
        es.close()
        scheduleReconnect()
      }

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

      // Store named handler references so we can remove them on cleanup
      const boundHandlers = {}
      Object.entries(handlers).forEach(([event, handler]) => {
        const listener = (e) => {
          resetKeepaliveTimer() // any data = connection alive
          try { handler(JSON.parse(e.data)) } catch (err) {
            if (import.meta.env.DEV) console.warn(`[useSSE] Failed to parse ${event} event: ${err.message}`)
          }
        }
        boundHandlers[event] = listener
        es.addEventListener(event, listener)
      })
      handlersRef.current = boundHandlers
    }

    connect()
    return () => {
      clearTimeout(keepaliveTimer.current)
      const es = esRef.current
      if (es) {
        // Remove all named listeners before closing
        Object.entries(handlersRef.current).forEach(([event, listener]) => {
          es.removeEventListener(event, listener)
        })
        es.close()
      }
    }
  // All setter functions are stable Zustand selectors — safe to omit from deps.
  // This effect should only run once on mount.
  }, []) // eslint-disable-line react-hooks/exhaustive-deps
}
