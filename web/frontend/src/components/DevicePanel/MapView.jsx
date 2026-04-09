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

// Zone ring radii (approximate meters from RSSI-based zone classification)
const ZONE_RINGS = [
  { zone: 'IMMEDIATE', radius: 3, color: '#ff3b30', label: '< 10 ft' },
  { zone: 'NEAR', radius: 15, color: '#ff9f0a', label: '10-50 ft' },
  { zone: 'MEDIUM', radius: 45, color: '#ffd60a', label: '50-150 ft' },
  { zone: 'FAR', radius: 150, color: '#30d158', label: '150-500 ft' },
]

/** Escape HTML to prevent XSS in Leaflet tooltips (rendered as HTML by default). */
function esc(s) {
  if (!s) return ''
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

/** Get risk-based color for a device marker */
function riskColor(risk) {
  if (risk >= 35) return '#ff3b30'
  if (risk >= 25) return '#ff9f0a'
  if (risk >= 15) return '#ffd60a'
  return '#30d158'
}

// ── Zone Summary Overlay ──────────────────────────────────────

function ZoneSummary({ zones }) {
  if (!zones || Object.keys(zones).length === 0) return null

  const zoneOrder = ['IMMEDIATE', 'NEAR', 'MEDIUM', 'FAR', 'DISTANT']
  const zoneColors = { IMMEDIATE: '#ff3b30', NEAR: '#ff9f0a', MEDIUM: '#ffd60a', FAR: '#30d158', DISTANT: 'var(--aegis-muted)' }

  return (
    <div className="absolute bottom-4 left-4 z-[1000] rounded-lg p-2.5"
         style={{ background: 'color-mix(in srgb, var(--aegis-bg2) 90%, transparent)', border: '1px solid var(--aegis-border)', backdropFilter: 'blur(8px)' }}>
      <div className="text-[9px] uppercase font-semibold mb-1.5" style={{ color: 'var(--aegis-muted)', letterSpacing: '0.05em' }}>
        Device Zones
      </div>
      {zoneOrder.map(z => {
        const count = zones[z] || 0
        if (count === 0) return null
        return (
          <div key={z} className="flex items-center gap-2 py-0.5">
            <span className="w-2 h-2 rounded-full shrink-0" style={{ background: zoneColors[z] }} />
            <span className="text-[10px]" style={{ color: 'var(--aegis-text)' }}>{z}</span>
            <span className="text-[10px] ml-auto font-mono" style={{ color: 'var(--aegis-muted)' }}>{count}</span>
          </div>
        )
      })}
    </div>
  )
}


export function MapView() {
  const containerRef = useRef(null)
  const mapRef = useRef(null)
  const tileRef = useRef(null)
  const trackLayerRef = useRef(null)
  const hasFittedRef = useRef(false)
  const leafletRef = useRef(null)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const riskScores = useDeviceStore(s => s.riskScores)
  const theme = useSystemStore(s => s.theme)
  const [track, setTrack] = useState([])
  const [gpsStatus, setGpsStatus] = useState(null)
  const [error, setError] = useState(null)
  const [bearingDevices, setBearingDevices] = useState([])
  const [trilateratedDevices, setTrilateratedDevices] = useState([])
  const [sensors, setSensors] = useState({})
  const [zoneSummary, setZoneSummary] = useState(null)
  const bearingLayersRef = useRef([])
  const trilatLayersRef = useRef([])
  const sensorLayersRef = useRef([])
  const zoneRingLayersRef = useRef([])
  const deviceMarkerLayersRef = useRef([])
  const [showZoneRings, setShowZoneRings] = useState(true)
  const [showDeviceMarkers, setShowDeviceMarkers] = useState(true)
  const gpsAccuracyLayerRef = useRef(null)

  // Build risk map for quick lookups
  const riskMap = {}
  ;(riskScores || []).forEach(r => { riskMap[(r.bssid || r.mac || '').toUpperCase()] = r.score ?? 0 })

  // Fetch GPS track + status
  useEffect(() => {
    const fetchData = async () => {
      const [trackData, statusData] = await Promise.all([
        apiFetch('/api/gps_track', {}, { retries: 1 }),
        apiFetch('/api/gps_status', {}, { retries: 1 }),
      ])
      if (trackData) {
        const points = Array.isArray(trackData) ? trackData : (trackData.data || [])
        setTrack(points)
      }
      if (statusData) setGpsStatus(statusData)
    }
    fetchData()
    // Poll fast (3s) until map is centered on a real GPS fix, then slow down to 30s
    let fast = setInterval(fetchData, 3000)
    let slow = null
    const checkCentered = setInterval(() => {
      if (hasFittedRef.current && fast) {
        clearInterval(fast)
        fast = null
        slow = setInterval(fetchData, 30000)
        clearInterval(checkCentered)
      }
    }, 3000)
    return () => { fast && clearInterval(fast); slow && clearInterval(slow); clearInterval(checkCentered) }
  }, [])

  // Fetch zone summary
  useEffect(() => {
    const fetchZones = async () => {
      const data = await apiFetch('/api/zones/summary', {}, { retries: 1 })
      if (data) setZoneSummary(data)
    }
    fetchZones()
    const interval = setInterval(fetchZones, 10000)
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

        // Default center: use GPS status if available, otherwise a neutral fallback
        // Fallback center — overridden as soon as GPS/WiFi geolocation arrives
        const defaultCenter = [39.0997, -94.5786]
        const map = L.map(containerRef.current, { background: false, maxZoom: 20 })
          .setView(defaultCenter, 19)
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

  // Center map on GPS when valid coordinates exist — ALWAYS wins over track fitting.
  // GPS mode oscillates 0↔3 even with good coords; center on lat/lon != 0 regardless.
  const gpsCenteredRef = useRef(false)
  useEffect(() => {
    if (!mapRef.current || gpsCenteredRef.current) return
    if (gpsStatus && gpsStatus.lat && gpsStatus.lon &&
        (gpsStatus.lat !== 0 || gpsStatus.lon !== 0)) {
      const zoom = gpsStatus.mode >= 2 ? 19 : 18
      mapRef.current.setView([gpsStatus.lat, gpsStatus.lon], zoom)
      gpsCenteredRef.current = true
      hasFittedRef.current = true
    }
  }, [gpsStatus])

  // Draw GPS track
  useEffect(() => {
    if (!mapRef.current || track.length === 0 || !leafletRef.current) return
    try {
      if (trackLayerRef.current) {
        try { mapRef.current.removeLayer(trackLayerRef.current) } catch {}
        trackLayerRef.current = null
      }
      const points = track.filter(p => p.lat && p.lon).map(p => [p.lat, p.lon])
      if (points.length > 0) {
        // Break track into segments when position jumps > 500m (source change, e.g. WiFi→GPS)
        const MAX_GAP_DEG = 0.005 // ~500m
        const segments = [[points[0]]]
        for (let i = 1; i < points.length; i++) {
          const dLat = Math.abs(points[i][0] - points[i - 1][0])
          const dLon = Math.abs(points[i][1] - points[i - 1][1])
          if (dLat > MAX_GAP_DEG || dLon > MAX_GAP_DEG) {
            segments.push([points[i]]) // start new segment
          } else {
            segments[segments.length - 1].push(points[i])
          }
        }
        const group = leafletRef.current.layerGroup()
        segments.forEach(seg => {
          if (seg.length >= 2) {
            leafletRef.current.polyline(seg, { color: '#007aff', weight: 3, opacity: 0.7 }).addTo(group)
          } else if (seg.length === 1) {
            // Single isolated point — draw as dot so it's visible
            leafletRef.current.circleMarker(seg[0], { radius: 4, color: '#007aff', fillOpacity: 0.7, weight: 1 }).addTo(group)
          }
        })
        group.addTo(mapRef.current)
        trackLayerRef.current = group
        if (!hasFittedRef.current) {
          // Delay track fitting 500ms to let GPS center effect win the race
          // (both states update on the same fetch, effects fire same cycle)
          setTimeout(() => {
            if (hasFittedRef.current || !mapRef.current) return
            const bounds = leafletRef.current.latLngBounds(points)
            const ne = bounds.getNorthEast()
            const sw = bounds.getSouthWest()
            const spread = Math.abs(ne.lat - sw.lat) + Math.abs(ne.lng - sw.lng)
            if (spread < 0.0005) {
              mapRef.current.setView(bounds.getCenter(), 19)
            } else {
              mapRef.current.fitBounds(bounds.pad(0.1))
            }
            hasFittedRef.current = true
          }, 500)
        }
      }
    } catch (err) {
      if (import.meta.env.DEV) console.warn('[MapView] track update error:', err.message)
    }
  }, [track])

  // Draw zone rings around last GPS position
  useEffect(() => {
    if (!mapRef.current || !leafletRef.current) return
    zoneRingLayersRef.current.forEach(layer => {
      try { mapRef.current.removeLayer(layer) } catch {}
    })
    zoneRingLayersRef.current = []

    if (!showZoneRings) return

    // Use last GPS track point or sensor position as center
    const trackPoints = track.filter(p => p.lat && p.lon)
    const lastGps = trackPoints.length > 0 ? trackPoints[trackPoints.length - 1] : null
    const sensorEntries = Object.values(sensors).filter(s => s.lat && s.lon)
    const center = lastGps || (sensorEntries.length > 0 ? sensorEntries[0] : null)
    if (!center) return

    ZONE_RINGS.forEach(({ radius, color, label }) => {
      const circle = leafletRef.current.circle([center.lat, center.lon], {
        radius, color, fillColor: color, fillOpacity: 0.03,
        weight: 1, dashArray: '4 4', interactive: false,
      }).addTo(mapRef.current)
      circle.bindTooltip(label, { permanent: false, direction: 'top' })
      zoneRingLayersRef.current.push(circle)
    })
  }, [track, sensors, showZoneRings])

  // Draw GPS accuracy circle when using WiFi geolocation
  useEffect(() => {
    if (!mapRef.current || !leafletRef.current) return
    if (gpsAccuracyLayerRef.current) {
      try { mapRef.current.removeLayer(gpsAccuracyLayerRef.current) } catch {}
      gpsAccuracyLayerRef.current = null
    }
    if (!gpsStatus || !gpsStatus.lat || !gpsStatus.lon) return
    const accuracy = gpsStatus.accuracy || 0
    // Only show accuracy circle for WiFi/coarse fixes (> 100m)
    if (accuracy > 100 && gpsStatus.source === 'wifi') {
      const circle = leafletRef.current.circle(
        [gpsStatus.lat, gpsStatus.lon],
        {
          radius: Math.min(accuracy, 50000),
          color: '#007aff', fillColor: '#007aff', fillOpacity: 0.04,
          weight: 1, dashArray: '8 4', interactive: false,
        }
      ).addTo(mapRef.current)
      circle.bindTooltip(
        `WiFi location (~${(accuracy / 1000).toFixed(0)}km accuracy)`,
        { permanent: false, direction: 'top' }
      )
      gpsAccuracyLayerRef.current = circle
    }
  }, [gpsStatus])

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

      const color = conf >= 0.7 ? '#30d158' : conf >= 0.4 ? '#ff9f0a' : '#ff3b30'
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
        color: '#ff9f0a', fillColor: '#ff9f0a', fillOpacity: 0.1,
        weight: 1, dashArray: '4,4',
      }).addTo(mapRef.current)
      trilatLayersRef.current.push(accCircle)

      const risk = riskMap[(dev.bssid || '').toUpperCase()] || 0
      const color = riskColor(risk)

      const marker = leafletRef.current.circleMarker([dev.lat, dev.lon], {
        radius: 6, color, fillColor: color,
        fillOpacity: 0.8, weight: 2,
      }).addTo(mapRef.current)

      marker.bindTooltip(
        `${esc(dev.vendor || dev.bssid)}` +
        (dev.signal_dbm != null ? ` (${dev.signal_dbm} dBm)` : '') +
        `<br>Risk: ${risk} · Accuracy: ${Math.round(dev.accuracy_m || 0)}m`,
        { permanent: false, direction: 'top' }
      )
      marker.on('click', () => selectDevice(dev.bssid))
      trilatLayersRef.current.push(marker)
    })
  }, [trilateratedDevices, selectDevice, riskScores])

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
        radius: 8, color: '#007aff', fillColor: '#007aff',
        fillOpacity: 0.9, weight: 2,
      }).addTo(mapRef.current)
      marker.bindTooltip(
        `Sensor: ${esc(pos.label || id)}`,
        { permanent: true, direction: 'right', className: 'sensor-label' }
      )
      sensorLayersRef.current.push(marker)
    })
  }, [sensors])

  // Draw estimated device positions (RSSI-based distance from GPS center)
  useEffect(() => {
    if (!mapRef.current || !leafletRef.current) return
    deviceMarkerLayersRef.current.forEach(layer => {
      try { mapRef.current.removeLayer(layer) } catch {}
    })
    deviceMarkerLayersRef.current = []

    if (!showDeviceMarkers) return

    // Need a GPS center to place devices around
    const trackPoints = track.filter(p => p.lat && p.lon)
    const lastGps = trackPoints.length > 0 ? trackPoints[trackPoints.length - 1] : null
    const center = lastGps || (gpsStatus && gpsStatus.lat && gpsStatus.lon ? gpsStatus : null)
    if (!center) return

    const L = leafletRef.current
    const cosLat = Math.cos(center.lat * Math.PI / 180)

    wifiDevices.forEach((dev, i) => {
      if (!dev.bssid) return
      // Skip devices already shown by trilateration
      if (trilateratedDevices.some(t => t.bssid === dev.bssid)) return

      // Estimate distance from signal strength (log-distance path loss)
      const rssi = dev.signal_dbm ?? dev.rssi ?? -70
      const distMeters = Math.min(Math.max(Math.pow(10, (-40 - rssi) / 25) * 3, 3), 500)

      // Spread devices in a circle using golden angle for even distribution
      const angle = (i * 2.399963) // golden angle in radians
      const dLat = (distMeters / 111320) * Math.cos(angle)
      const dLon = (distMeters / (111320 * cosLat)) * Math.sin(angle)

      const risk = riskMap[(dev.bssid || '').toUpperCase()] || 0
      const color = dev.authorized ? '#30d158' : riskColor(risk)

      const marker = L.circleMarker([center.lat + dLat, center.lon + dLon], {
        radius: 5, color, fillColor: color,
        fillOpacity: dev.authorized ? 0.4 : 0.7, weight: 1.5,
      }).addTo(mapRef.current)

      marker.bindTooltip(
        `${esc(dev.vendor || dev.bssid)} ${esc(dev.ssid || '')}` +
        `<br>${rssi} dBm · ~${Math.round(distMeters)}m` +
        (dev.authorized ? '<br><em>Authorized</em>' : ''),
        { permanent: false, direction: 'top' }
      )
      marker.on('click', () => selectDevice(dev.bssid))
      deviceMarkerLayersRef.current.push(marker)
    })
  }, [wifiDevices, track, gpsStatus, trilateratedDevices, showDeviceMarkers, riskScores, selectDevice])

  // ── No GPS empty state ──────────────────────────────────────

  const hasGpsFix = gpsStatus && gpsStatus.mode >= 2
  const hasTrack = track.filter(p => p.lat && p.lon).length > 0
  const hasSensors = Object.values(sensors).filter(s => s.lat && s.lon).length > 0
  const hasTrilat = trilateratedDevices.length > 0
  const hasBearings = bearingDevices.length > 0
  const hasAnyGeo = hasTrack || hasSensors || hasTrilat || hasBearings

  if (error) {
    return (
      <div className="flex items-center justify-center h-full text-xs"
           style={{ color: 'var(--aegis-muted)', background: 'var(--aegis-bg)' }}>
        {error}
      </div>
    )
  }

  return (
    <div className="w-full h-full relative" style={{ background: 'var(--aegis-bg3)' }}>
      <div ref={containerRef} className="w-full h-full" />

      {/* Map layer toggles */}
      <div className="absolute top-2 right-2 z-[1000] flex gap-1.5">
        <button className="text-[10px] px-2 py-0.5 rounded"
                style={{
                  background: showZoneRings ? 'var(--aegis-accent-bg)' : 'var(--aegis-bg3)',
                  color: showZoneRings ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  border: '1px solid var(--aegis-border)', cursor: 'pointer',
                }}
                onClick={() => setShowZoneRings(p => !p)}>
          Zones
        </button>
        <button className="text-[10px] px-2 py-0.5 rounded"
                style={{
                  background: showDeviceMarkers ? 'var(--aegis-accent-bg)' : 'var(--aegis-bg3)',
                  color: showDeviceMarkers ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  border: '1px solid var(--aegis-border)', cursor: 'pointer',
                }}
                onClick={() => setShowDeviceMarkers(p => !p)}>
          Devices
        </button>
      </div>

      {/* Zone summary overlay */}
      <ZoneSummary zones={zoneSummary} />

      {/* No GPS info overlay */}
      {!hasAnyGeo && (
        <div className="absolute inset-0 z-[999] flex items-center justify-center pointer-events-none">
          <div className="rounded-lg p-6 max-w-sm text-center pointer-events-auto"
               style={{ background: 'color-mix(in srgb, var(--aegis-bg2) 95%, transparent)', border: '1px solid var(--aegis-border)', backdropFilter: 'blur(8px)' }}>
            <div className="text-lg mb-2" style={{ opacity: 0.3 }}>📍</div>
            <div className="text-sm font-medium mb-2" style={{ color: 'var(--aegis-text)' }}>
              No location data
            </div>
            <div className="text-[11px] leading-relaxed" style={{ color: 'var(--aegis-muted)' }}>
              {!hasGpsFix && 'GPS has no fix. '}
              The map shows device positions when GPS tracking or directional antenna bearing data is available.
              Connect a GPS receiver or register sensor positions to enable geospatial features.
            </div>
            <div className="text-[10px] mt-3 space-y-1" style={{ color: 'var(--aegis-muted)' }}>
              <div>GPS: {gpsStatus ? (gpsStatus.mode >= 2 ? `${gpsStatus.mode}D fix` : 'No fix') : 'Checking...'}</div>
              <div>Sensors: {Object.keys(sensors).length} registered</div>
              <div>Bearings: {bearingDevices.length} devices</div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
