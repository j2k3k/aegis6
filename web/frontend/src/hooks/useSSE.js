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
  const setAlerts = useEventStore(s => s.setAlerts)
  const setSignals = useEventStore(s => s.setSignals)
  const setProbes = useEventStore(s => s.setProbes)
  const setChains = useEventStore(s => s.setChains)
  const setNotes = useEventStore(s => s.setNotes)
  const setAgentFindings = useEventStore(s => s.setAgentFindings)
  const setP2pSessions = useEventStore(s => s.setP2pSessions)

  useEffect(() => {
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
          try { handler(JSON.parse(e.data)) } catch {}
        })
      })
    }

    connect()
    return () => esRef.current?.close()
  }, []) // eslint-disable-line react-hooks/exhaustive-deps
}
