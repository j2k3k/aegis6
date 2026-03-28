import { useEffect, useState, useRef } from 'react'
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

  // Fetch GPS track
  useEffect(() => {
    const fetchTrack = async () => {
      const data = await apiFetch('/api/gps_track', {}, { retries: 1 })
      if (data) setTrack(data)
      else setError('GPS data unavailable')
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
