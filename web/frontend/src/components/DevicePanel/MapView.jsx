import { useEffect, useState, useRef, useCallback } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'
import { useSystemStore } from '../../stores/systemStore'
import { apiFetch } from '../../hooks/useApi'

// Local tile proxy — serves from disk cache, falls back to CDN server-side.
const LOCAL_TILE_PROVIDER = {
  url: '/api/tiles/{z}/{x}/{y}.png',
  attribution: '&copy; OSM contributors',
}

const DARK_TILE_PROVIDERS = [
  LOCAL_TILE_PROVIDER,
  {
    url: 'https://tiles.stadiamaps.com/tiles/alidade_smooth_dark/{z}/{x}/{y}{r}.png',
    attribution: '&copy; OSM contributors &copy; Stadia Maps',
  },
  {
    url: 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',
    attribution: '&copy; OSM contributors &copy; CARTO',
  },
  {
    url: 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',
    attribution: '&copy; OSM contributors',
  },
]

const LIGHT_TILE_PROVIDERS = [
  LOCAL_TILE_PROVIDER,
  {
    url: 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',
    attribution: '&copy; OSM contributors',
  },
]

/** Escape HTML to prevent XSS in Leaflet tooltips (rendered as HTML by default). */
function esc(s) {
  if (!s) return ''
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

export function MapView() {
  const containerRef = useRef(null)
  const mapRef = useRef(null)
  const tileRef = useRef(null)
  const trackLayerRef = useRef(null)
  const hasFittedRef = useRef(false)
  const leafletRef = useRef(null) // Leaflet module — set once by initMap, used by all effects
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

  // Probe tile providers by loading a test tile image.
  const probeTiles = useCallback(async (providers) => {
    for (const provider of providers) {
      if (provider.url.startsWith('/')) return provider
      try {
        const ok = await new Promise((resolve) => {
          const img = new Image()
          const timer = setTimeout(() => { img.onload = null; img.onerror = null; img.src = ''; resolve(false) }, 4000)
          img.onload = () => { clearTimeout(timer); resolve(true) }
          img.onerror = () => { clearTimeout(timer); resolve(false) }
          img.src = provider.url
            .replace('{s}', 'a').replace('{z}', '1')
            .replace('{x}', '0').replace('{y}', '0').replace('{r}', '')
        })
        if (ok) return provider
      } catch { /* next provider */ }
    }
    return providers[providers.length - 1]
  }, [])

  // Initialize map
  useEffect(() => {
    if (!containerRef.current || mapRef.current) return

    const initMap = async () => {
      try {
        const L = await import('leaflet')
        leafletRef.current = L

        // Inject Leaflet CSS from local assets (CSP blocks external CDNs)
        if (!document.querySelector('link[href$="leaflet.css"]')) {
          const link = document.createElement('link')
          link.rel = 'stylesheet'
          link.href = '/assets/leaflet.css'
          document.head.appendChild(link)
        }

        // Use local marker images (CSP blocks unpkg CDN for img-src)
        delete L.Icon.Default.prototype._getIconUrl
        L.Icon.Default.mergeOptions({
          iconUrl: '/assets/marker-icon.png',
          iconRetinaUrl: '/assets/marker-icon-2x.png',
          shadowUrl: '/assets/marker-shadow.png',
        })

        const map = L.map(containerRef.current, { background: false })
          .setView([39.0997, -94.5786], 17)
        containerRef.current.style.background = 'var(--aegis-bg3)'

        const providers = theme === 'dark' ? DARK_TILE_PROVIDERS : LIGHT_TILE_PROVIDERS
        const tileConfig = await probeTiles(providers)
        const tile = L.tileLayer(tileConfig.url, {
          attribution: tileConfig.attribution,
          maxZoom: 19,
          errorTileUrl: '',
        }).addTo(map)

        mapRef.current = map
        tileRef.current = tile
      } catch (err) {
        if (import.meta.env.DEV) console.error('[MapView] init error:', err)
        setError('Map library unavailable')
      }
    }

    initMap()
    return () => {
      if (mapRef.current) {
        mapRef.current.remove()
        mapRef.current = null
        tileRef.current = null
        hasFittedRef.current = false
      }
    }
  }, [])

  // Switch tile layer when theme changes
  useEffect(() => {
    if (!mapRef.current || !tileRef.current || !leafletRef.current) return
    const switchTiles = async () => {
      try {
        const providers = theme === 'dark' ? DARK_TILE_PROVIDERS : LIGHT_TILE_PROVIDERS
        const tileConfig = await probeTiles(providers)
        mapRef.current.removeLayer(tileRef.current)
        const newTile = leafletRef.current.tileLayer(tileConfig.url, {
          attribution: tileConfig.attribution,
          maxZoom: 19,
        }).addTo(mapRef.current)
        tileRef.current = newTile
      } catch (err) {
        if (import.meta.env.DEV) console.warn('[MapView] tile switch error:', err.message)
      }
    }
    switchTiles()
  }, [theme])

  // Fetch bearing devices
  useEffect(() => {
    const fetchBearings = async () => {
      const data = await apiFetch('/api/bearing/devices', {}, { retries: 1 })
      if (data) setBearingDevices(data)
    }
    fetchBearings()
    const interval = setInterval(fetchBearings, 15000)
    return () => clearInterval(interval)
  }, [])

  // Fetch trilaterated devices + sensors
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

  // Draw GPS track — only touches its own layer ref, fitBounds only on first load
  useEffect(() => {
    if (!mapRef.current || track.length === 0 || !leafletRef.current) return
    try {
      if (trackLayerRef.current) {
        try { mapRef.current.removeLayer(trackLayerRef.current) } catch {}
        trackLayerRef.current = null
      }
      const points = track.filter(p => p.lat && p.lon).map(p => [p.lat, p.lon])
      if (points.length > 0) {
        const line = leafletRef.current.polyline(points, { color: '#6366f1', weight: 3, opacity: 0.7 }).addTo(mapRef.current)
        trackLayerRef.current = line
        if (!hasFittedRef.current) {
          mapRef.current.fitBounds(leafletRef.current.latLngBounds(points).pad(0.1))
          hasFittedRef.current = true
        }
      }
    } catch (err) {
      if (import.meta.env.DEV) console.warn('[MapView] track update error:', err.message)
    }
  }, [track])

  // Draw bearing lines
  useEffect(() => {
    if (!mapRef.current || !track.length || !bearingDevices.length || !leafletRef.current) return
    bearingLayersRef.current.forEach(layer => {
      try { mapRef.current.removeLayer(layer) } catch {}
    })
    bearingLayersRef.current = []

    const lastPos = track.filter(p => p.lat && p.lon).pop()
    if (!lastPos) return

    bearingDevices.forEach(dev => {
      if (dev.bearing_deg == null) return
      const conf = dev.bearing_confidence || 0
      const bearingRad = dev.bearing_deg * Math.PI / 180
      const lineLenM = 200
      const cosLat = Math.cos(Math.max(-85, Math.min(85, lastPos.lat)) * Math.PI / 180)
      if (Math.abs(cosLat) < 0.01) return
      const dLat = (lineLenM / 111320) * Math.cos(bearingRad)
      const dLon = (lineLenM / (111320 * cosLat)) * Math.sin(bearingRad)

      const color = conf >= 0.7 ? '#22c55e' : conf >= 0.4 ? '#f59e0b' : '#ef4444'
      const line = leafletRef.current.polyline(
        [[lastPos.lat, lastPos.lon], [lastPos.lat + dLat, lastPos.lon + dLon]],
        { color, weight: 2, opacity: 0.7, dashArray: '6,4' }
      ).addTo(mapRef.current)

      line.bindTooltip(
        `${esc(dev.vendor || dev.bssid)} — ${Math.round(dev.bearing_deg)}° (${Math.round(conf * 100)}%)`,
        { permanent: false, direction: 'top' }
      )
      bearingLayersRef.current.push(line)
    })
  }, [track, bearingDevices])

  // Draw trilaterated device positions
  useEffect(() => {
    if (!mapRef.current || !leafletRef.current) return
    trilatLayersRef.current.forEach(layer => {
      try { mapRef.current.removeLayer(layer) } catch {}
    })
    trilatLayersRef.current = []

    trilateratedDevices.forEach(dev => {
      if (!dev.lat || !dev.lon) return
      const accCircle = leafletRef.current.circle([dev.lat, dev.lon], {
        radius: Math.max(dev.accuracy_m || 10, 5),
        color: '#f59e0b', fillColor: '#f59e0b', fillOpacity: 0.1,
        weight: 1, dashArray: '4,4',
      }).addTo(mapRef.current)
      trilatLayersRef.current.push(accCircle)

      const marker = leafletRef.current.circleMarker([dev.lat, dev.lon], {
        radius: 6, color: '#ef4444', fillColor: '#ef4444',
        fillOpacity: 0.8, weight: 2,
      }).addTo(mapRef.current)

      marker.bindTooltip(
        `${esc(dev.vendor || dev.bssid)}` +
        (dev.signal_dbm != null ? ` (${dev.signal_dbm} dBm)` : '') +
        `<br>Accuracy: ${Math.round(dev.accuracy_m || 0)}m`,
        { permanent: false, direction: 'top' }
      )
      marker.on('click', () => selectDevice(dev.bssid))
      trilatLayersRef.current.push(marker)
    })
  }, [trilateratedDevices, selectDevice])

  // Draw sensor position markers
  useEffect(() => {
    if (!mapRef.current || !leafletRef.current) return
    sensorLayersRef.current.forEach(layer => {
      try { mapRef.current.removeLayer(layer) } catch {}
    })
    sensorLayersRef.current = []

    Object.entries(sensors).forEach(([id, pos]) => {
      if (!pos.lat || !pos.lon) return
      const marker = leafletRef.current.circleMarker([pos.lat, pos.lon], {
        radius: 8, color: '#3b82f6', fillColor: '#3b82f6',
        fillOpacity: 0.9, weight: 2,
      }).addTo(mapRef.current)
      marker.bindTooltip(
        `Sensor: ${esc(pos.label || id)}`,
        { permanent: true, direction: 'right', className: 'sensor-label' }
      )
      sensorLayersRef.current.push(marker)
    })
  }, [sensors])

  if (error) {
    return (
      <div className="flex items-center justify-center h-full text-xs"
           style={{ color: 'var(--aegis-muted)', background: 'var(--aegis-bg)' }}>
        {error}
      </div>
    )
  }

  return <div ref={containerRef} className="w-full h-full" style={{ background: 'var(--aegis-bg3)' }} />
}
