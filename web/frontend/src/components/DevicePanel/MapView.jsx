import { useEffect, useState, useRef, useCallback } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'
import { useSystemStore } from '../../stores/systemStore'
import { apiFetch } from '../../hooks/useApi'

const TILE_LAYERS = {
  dark: {
    url: 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',
    attribution: '&copy; OSM contributors &copy; CARTO',
  },
  light: {
    url: 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',
    attribution: '&copy; OSM contributors',
  },
}

export function MapView() {
  const containerRef = useRef(null)
  const mapRef = useRef(null)
  const tileRef = useRef(null)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const theme = useSystemStore(s => s.theme)
  const [track, setTrack] = useState([])
  const [error, setError] = useState(null)
  const [bearingDevices, setBearingDevices] = useState([])
  const [trilateratedDevices, setTrilateratedDevices] = useState([])
  const [sensors, setSensors] = useState({})
  const bearingLayersRef = useRef([])
  const trilatLayersRef = useRef([])
  const sensorLayersRef = useRef([])

  // Fetch GPS track
  useEffect(() => {
    const fetchTrack = async () => {
      const data = await apiFetch('/api/gps_track', {}, { retries: 1 })
      if (data) {
        // API returns paginated {data: [...], pagination: {...}}
        const points = Array.isArray(data) ? data : (data.data || [])
        setTrack(points)
      } else {
        setError('GPS data unavailable')
      }
    }
    fetchTrack()
    const interval = setInterval(fetchTrack, 30000)
    return () => clearInterval(interval)
  }, [])

  // Initialize map with Leaflet (loaded dynamically)
  useEffect(() => {
    if (!containerRef.current || mapRef.current) return

    const initMap = async () => {
      try {
        const L = await import('leaflet')

        delete L.Icon.Default.prototype._getIconUrl
        L.Icon.Default.mergeOptions({
          iconUrl: 'https://unpkg.com/leaflet@1.9.4/dist/images/marker-icon.png',
          iconRetinaUrl: 'https://unpkg.com/leaflet@1.9.4/dist/images/marker-icon-2x.png',
          shadowUrl: 'https://unpkg.com/leaflet@1.9.4/dist/images/marker-shadow.png',
        })

        if (!document.querySelector('link[href*="leaflet.css"]')) {
          const link = document.createElement('link')
          link.rel = 'stylesheet'
          link.href = 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.css'
          document.head.appendChild(link)
        }

        const map = L.map(containerRef.current).setView([39.0997, -94.5786], 17)
        const tileConfig = theme === 'dark' ? TILE_LAYERS.dark : TILE_LAYERS.light
        const tile = L.tileLayer(tileConfig.url, {
          attribution: tileConfig.attribution,
          maxZoom: 19,
        }).addTo(map)

        mapRef.current = map
        tileRef.current = tile
      } catch (err) {
        setError('Map library unavailable')
      }
    }

    initMap()
    return () => {
      if (mapRef.current) {
        mapRef.current.remove()
        mapRef.current = null
        tileRef.current = null
      }
    }
  }, [])

  // Switch tile layer when theme changes
  useEffect(() => {
    if (!mapRef.current || !tileRef.current) return
    try {
      const L = window.L
      if (!L) return
      const tileConfig = theme === 'dark' ? TILE_LAYERS.dark : TILE_LAYERS.light
      mapRef.current.removeLayer(tileRef.current)
      const newTile = L.tileLayer(tileConfig.url, {
        attribution: tileConfig.attribution,
        maxZoom: 19,
      }).addTo(mapRef.current)
      tileRef.current = newTile
    } catch (err) {
      console.warn('[MapView] tile layer switch error: ' + err.message)
    }
  }, [theme])

  // Fetch devices with bearing data (Sprint 3)
  useEffect(() => {
    const fetchBearings = async () => {
      const data = await apiFetch('/api/bearing/devices', {}, { retries: 1 })
      if (data) setBearingDevices(data)
    }
    fetchBearings()
    const interval = setInterval(fetchBearings, 15000)
    return () => clearInterval(interval)
  }, [])

  // Fetch trilaterated devices + sensors (Sprint 9)
  useEffect(() => {
    const fetchTrilat = async () => {
      const [devs, sens] = await Promise.all([
        apiFetch('/api/trilaterate/devices', {}, { retries: 1 }),
        apiFetch('/api/sensors', {}, { retries: 1 }),
      ])
      if (devs) setTrilateratedDevices(devs)
      if (sens) setSensors(sens)
    }
    fetchTrilat()
    const interval = setInterval(fetchTrilat, 15000)
    return () => clearInterval(interval)
  }, [])

  // Draw bearing lines from sensor position (Sprint 3)
  useEffect(() => {
    if (!mapRef.current || !track.length || !bearingDevices.length) return
    const L = window.L
    if (!L || !L.polyline) return

    // Remove old bearing layers
    bearingLayersRef.current.forEach(layer => {
      try { mapRef.current.removeLayer(layer) } catch {}
    })
    bearingLayersRef.current = []

    // Use last GPS position as sensor position
    const lastPos = track.filter(p => p.lat && p.lon).pop()
    if (!lastPos) return

    bearingDevices.forEach(dev => {
      if (dev.bearing_deg == null) return
      const conf = dev.bearing_confidence || 0
      const bearingRad = (dev.bearing_deg) * Math.PI / 180
      // Draw bearing line ~200m from sensor position
      const lineLenM = 200
      const cosLat = Math.cos(Math.max(-85, Math.min(85, lastPos.lat)) * Math.PI / 180)
      if (Math.abs(cosLat) < 0.01) return
      const dLat = (lineLenM / 111320) * Math.cos(bearingRad)
      const dLon = (lineLenM / (111320 * cosLat)) * Math.sin(bearingRad)
      const endLat = lastPos.lat + dLat
      const endLon = lastPos.lon + dLon

      const color = conf >= 0.7 ? '#22c55e' : conf >= 0.4 ? '#f59e0b' : '#ef4444'
      const line = L.polyline(
        [[lastPos.lat, lastPos.lon], [endLat, endLon]],
        { color, weight: 2, opacity: 0.7, dashArray: '6,4' }
      ).addTo(mapRef.current)

      line.bindTooltip(
        `${dev.vendor || dev.bssid} — ${Math.round(dev.bearing_deg)}° (${Math.round(conf * 100)}%)`,
        { permanent: false, direction: 'top' }
      )

      bearingLayersRef.current.push(line)
    })
  }, [track, bearingDevices])

  // Draw trilaterated device positions (Sprint 9)
  useEffect(() => {
    if (!mapRef.current) return
    const L = window.L
    if (!L || !L.circleMarker) return

    // Remove old trilat layers
    trilatLayersRef.current.forEach(layer => {
      try { mapRef.current.removeLayer(layer) } catch {}
    })
    trilatLayersRef.current = []

    trilateratedDevices.forEach(dev => {
      if (!dev.lat || !dev.lon) return

      // Accuracy circle
      const accCircle = L.circle([dev.lat, dev.lon], {
        radius: Math.max(dev.accuracy_m || 10, 5),
        color: '#f59e0b', fillColor: '#f59e0b', fillOpacity: 0.1,
        weight: 1, dashArray: '4,4',
      }).addTo(mapRef.current)
      trilatLayersRef.current.push(accCircle)

      // Device marker
      const marker = L.circleMarker([dev.lat, dev.lon], {
        radius: 6, color: '#ef4444', fillColor: '#ef4444',
        fillOpacity: 0.8, weight: 2,
      }).addTo(mapRef.current)

      marker.bindTooltip(
        `${dev.vendor || dev.bssid}` +
        (dev.signal_dbm != null ? ` (${dev.signal_dbm} dBm)` : '') +
        `<br>Accuracy: ${Math.round(dev.accuracy_m || 0)}m`,
        { permanent: false, direction: 'top' }
      )

      marker.on('click', () => selectDevice(dev.bssid))
      trilatLayersRef.current.push(marker)
    })
  }, [trilateratedDevices, selectDevice])

  // Draw sensor position markers (Sprint 9)
  useEffect(() => {
    if (!mapRef.current) return
    const L = window.L
    if (!L || !L.circleMarker) return

    sensorLayersRef.current.forEach(layer => {
      try { mapRef.current.removeLayer(layer) } catch {}
    })
    sensorLayersRef.current = []

    Object.entries(sensors).forEach(([id, pos]) => {
      if (!pos.lat || !pos.lon) return
      const marker = L.circleMarker([pos.lat, pos.lon], {
        radius: 8, color: '#3b82f6', fillColor: '#3b82f6',
        fillOpacity: 0.9, weight: 2,
      }).addTo(mapRef.current)

      marker.bindTooltip(
        `Sensor: ${pos.label || id}`,
        { permanent: true, direction: 'right', className: 'sensor-label' }
      )
      sensorLayersRef.current.push(marker)
    })
  }, [sensors])

  // Update track on map
  useEffect(() => {
    if (!mapRef.current || track.length === 0) return
    const L = window.L || {}
    if (!L.polyline) return

    try {
      const points = track.filter(p => p.lat && p.lon).map(p => [p.lat, p.lon])
      if (points.length > 0) {
        mapRef.current.eachLayer(layer => {
          if (layer._path) mapRef.current.removeLayer(layer)
        })

        L.polyline(points, { color: '#6366f1', weight: 3, opacity: 0.7 }).addTo(mapRef.current)
        mapRef.current.fitBounds(L.latLngBounds(points).pad(0.1))
      }
    } catch (err) {
      console.warn('[MapView] track update error: ' + err.message)
    }
  }, [track])

  if (error) {
    return (
      <div className="flex items-center justify-center h-full text-xs"
           style={{ color: 'var(--aegis-muted)', background: 'var(--aegis-bg)' }}>
        {error}
      </div>
    )
  }

  return <div ref={containerRef} className="w-full h-full" style={{ background: 'var(--aegis-bg)' }} />
}
