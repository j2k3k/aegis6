import { useEffect, useRef } from 'react'
import { useSystemStore } from '../stores/systemStore'
import { useDeviceStore } from '../stores/deviceStore'
import { useEventStore } from '../stores/eventStore'

export function useSSE() {
  const esRef = useRef(null)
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
      ]
      await Promise.allSettled(
        fetches.map(async ([url, setter]) => {
          try {
            const res = await fetch(url)
            if (res.ok) setter(await res.json())
            else console.warn(`[useSSE] ${url} returned ${res.status}`)
          } catch (err) {
            console.warn(`[useSSE] ${url} fetch failed: ${err.message}`)
          }
        })
      )
    }
    fetchInitial()

    // Fetch muted SSIDs for inline badges
    fetchMutedSsids()

    // Then connect SSE for real-time updates
    function connect() {
      const es = new EventSource('/api/stream')
      esRef.current = es

      es.onopen = () => setConnected(true)
      es.onerror = () => {
        setConnected(false)
        es.close()
        setTimeout(connect, 3000)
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
      }

      Object.entries(handlers).forEach(([event, handler]) => {
        es.addEventListener(event, (e) => {
          try { handler(JSON.parse(e.data)) } catch (err) {
            console.warn(`[useSSE] Failed to parse ${event} event: ${err.message}`)
          }
        })
      })
    }

    connect()
    return () => esRef.current?.close()
  }, []) // eslint-disable-line react-hooks/exhaustive-deps
}
