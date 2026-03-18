import { useEffect, useState, useRef } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'

export function MapView() {
  const containerRef = useRef(null)
  const mapRef = useRef(null)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const [track, setTrack] = useState([])
  const [error, setError] = useState(null)

  // Fetch GPS track
  useEffect(() => {
    const fetchTrack = async () => {
      try {
        const res = await fetch('/api/gps_track')
        const data = await res.json()
        setTrack(data)
      } catch {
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
        // Dynamically import leaflet
        const L = await import('leaflet')

        // Fix default icon paths
        delete L.Icon.Default.prototype._getIconUrl
        L.Icon.Default.mergeOptions({
          iconUrl: 'https://unpkg.com/leaflet@1.9.4/dist/images/marker-icon.png',
          iconRetinaUrl: 'https://unpkg.com/leaflet@1.9.4/dist/images/marker-icon-2x.png',
          shadowUrl: 'https://unpkg.com/leaflet@1.9.4/dist/images/marker-shadow.png',
        })

        // Add CSS
        if (!document.querySelector('link[href*="leaflet.css"]')) {
          const link = document.createElement('link')
          link.rel = 'stylesheet'
          link.href = 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.css'
          document.head.appendChild(link)
        }

        const map = L.map(containerRef.current).setView([39.0997, -94.5786], 17) // KC default
        L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
          attribution: '&copy; OSM contributors',
          maxZoom: 19,
        }).addTo(map)

        mapRef.current = map
      } catch (err) {
        setError('Map library unavailable')
      }
    }

    initMap()
    return () => {
      if (mapRef.current) {
        mapRef.current.remove()
        mapRef.current = null
      }
    }
  }, [])

  // Update track on map
  useEffect(() => {
    if (!mapRef.current || track.length === 0) return
    const L = window.L || {}
    if (!L.polyline) return

    try {
      const points = track.filter(p => p.lat && p.lon).map(p => [p.lat, p.lon])
      if (points.length > 0) {
        // Clear existing layers (simple approach)
        mapRef.current.eachLayer(layer => {
          if (layer._path) mapRef.current.removeLayer(layer)
        })

        L.polyline(points, { color: '#6366f1', weight: 3, opacity: 0.7 }).addTo(mapRef.current)
        mapRef.current.fitBounds(L.latLngBounds(points).pad(0.1))
      }
    } catch {}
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
