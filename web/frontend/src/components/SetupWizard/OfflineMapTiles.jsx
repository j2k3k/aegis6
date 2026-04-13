import { useState, useEffect, useRef } from 'react'
import { apiFetch } from '../../hooks/useApi'
import * as PS from '../panelStyles'
import { IconMapPin, IconDownload } from '../Icons'

export function OfflineMapTiles() {
  const [expanded, setExpanded] = useState(false)
  const [lat, setLat] = useState('')
  const [lon, setLon] = useState('')
  const [radius, setRadius] = useState(1.0)
  const [estimate, setEstimate] = useState(null)
  const [progress, setProgress] = useState(null)
  const [stats, setStats] = useState(null)
  const [geolocating, setGeolocating] = useState(false)
  const pollRef = useRef(null)
  const msgTimerRef = useRef(null)
  const [tileMsg, setTileMsg] = useState(null)

  const showTileMessage = (text, type = 'info', duration = 4000) => {
    if (msgTimerRef.current) clearTimeout(msgTimerRef.current)
    setTileMsg({ text, type })
    msgTimerRef.current = setTimeout(() => setTileMsg(null), duration)
  }

  const loadStats = async () => {
    const d = await apiFetch('/api/tiles/stats', {}, { allowHttpError: true })
    if (d?.error) {
      showTileMessage(d.error, 'error')
      return
    }
    if (d) setStats(d)
  }

  // Load cache stats on mount
  useEffect(() => {
    loadStats()
    return () => {
      clearInterval(pollRef.current)
      if (msgTimerRef.current) clearTimeout(msgTimerRef.current)
    }
  }, [])

  // Poll download progress when active
  useEffect(() => {
    if (progress?.status === 'downloading') {
      pollRef.current = setInterval(async () => {
        const p = await apiFetch('/api/tiles/progress', {}, { allowHttpError: true })
        if (p?.error) {
          clearInterval(pollRef.current)
          setProgress({ status: 'error', error: p.error })
          return
        }
        if (p) {
          setProgress(p)
          if (p.status !== 'downloading') {
            clearInterval(pollRef.current)
            loadStats()
          }
        }
      }, 1000)
      return () => clearInterval(pollRef.current)
    }
  }, [progress?.status])

  const useGPS = async () => {
    setGeolocating(true)
    try {
      // 1. Try GPS track points first (real GNSS fix)
      const d = await apiFetch('/api/gps_track?limit=1')
      const points = Array.isArray(d) ? d : (d?.data || [])
      if (points.length > 0) {
        setLat(points[0].lat.toFixed(6))
        setLon(points[0].lon.toFixed(6))
        setGeolocating(false)
        return
      }
      // 2. Try GPS status (WiFi-derived position when no track points)
      try {
        const gps = await apiFetch('/api/gps_status')
        if (gps?.lat && gps?.lon && (gps.lat !== 0 || gps.lon !== 0)) {
          setLat(gps.lat.toFixed(6))
          setLon(gps.lon.toFixed(6))
          showTileMessage('Using WiFi-derived GPS position (approximate)', 'info')
          setGeolocating(false)
          return
        }
      } catch { /* gps_status not available, continue */ }
      // 3. Fall back to browser geolocation
      if (navigator.geolocation) {
        navigator.geolocation.getCurrentPosition(
          pos => { setLat(pos.coords.latitude.toFixed(6)); setLon(pos.coords.longitude.toFixed(6)); setGeolocating(false) },
          () => { showTileMessage('Browser geolocation unavailable', 'error'); setGeolocating(false) },
          { timeout: 5000 }
        )
        return
      }
      showTileMessage('No GPS fix or browser geolocation available', 'error')
    } catch (err) {
      showTileMessage('GPS lookup failed: ' + (err.message || 'unknown error'), 'error')
    }
    setGeolocating(false)
  }

  const fetchEstimate = async () => {
    if (!lat || !lon) return
    const d = await apiFetch('/api/tiles/estimate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lat: parseFloat(lat), lon: parseFloat(lon), radius_km: radius }),
    }, { allowHttpError: true })
    if (d?.error) {
      showTileMessage(d.error, 'error')
      return
    }
    if (d) setEstimate(d)
  }

  const startDownload = async () => {
    if (!lat || !lon) return
    const d = await apiFetch('/api/tiles/download', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lat: parseFloat(lat), lon: parseFloat(lon), radius_km: radius }),
    }, { allowHttpError: true, confirm: true })
    if (d?.error) {
      setProgress({ status: 'error', error: d.error })
      return
    }
    if (d) setProgress(d.started ? { status: 'downloading', total: d.estimate?.tile_count || 0, done: 0 } : d)
  }

  const clearCache = async () => {
    const d = await apiFetch('/api/tiles/cache', { method: 'DELETE' }, { allowHttpError: true, confirm: true })
    if (d?.error) {
      showTileMessage(d.error, 'error')
      return
    }
    setStats(d || { size_mb: 0, tile_count: 0, has_tiles: false })
    setEstimate(null)
    setProgress(null)
    showTileMessage('Tile cache cleared')
  }

  const hasTiles = stats?.has_tiles
  const downloading = progress?.status === 'downloading'
  const pct = progress?.total > 0 ? Math.round((progress.done / progress.total) * 100) : 0

  return (
    <div style={{
      ...PS.card,
      padding: '10px 14px',
      borderColor: 'var(--aegis-border)',
      background: 'var(--aegis-bg2)',
    }}>
      <div
        onClick={() => setExpanded(!expanded)}
        style={{
          display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer',
          userSelect: 'none',
        }}
      >
        <IconMapPin size={16} style={{ color: hasTiles ? 'var(--aegis-success)' : 'var(--aegis-muted)', flexShrink: 0 }} />
        <div style={{ flex: 1 }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)' }}>
            Offline Map Tiles
            {hasTiles && (
              <span style={{ fontSize: 10, fontWeight: 400, color: 'var(--aegis-success)', marginLeft: 6 }}>
                {stats.tile_count} tiles · {stats.size_mb} MB
              </span>
            )}
          </div>
          <div style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.4, marginTop: 2 }}>
            Pre-download map tiles for your area so the map works on restricted or air-gapped networks.
          </div>
        </div>
        <span style={{
          fontSize: 10, color: 'var(--aegis-muted)', transition: 'transform 0.15s',
          transform: expanded ? 'rotate(180deg)' : 'none',
        }}>▾</span>
      </div>

      {expanded && (
        <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
          {tileMsg && (
            <div style={{
              fontSize: 10,
              lineHeight: 1.5,
              padding: '6px 10px',
              borderRadius: 4,
              color: tileMsg.type === 'error' ? 'var(--aegis-danger)' : 'var(--aegis-text)',
              background: tileMsg.type === 'error'
                ? 'color-mix(in srgb, var(--aegis-danger) 10%, transparent)'
                : 'color-mix(in srgb, var(--aegis-accent) 5%, transparent)',
              border: tileMsg.type === 'error'
                ? '1px solid color-mix(in srgb, var(--aegis-danger) 25%, transparent)'
                : '1px solid color-mix(in srgb, var(--aegis-accent) 15%, transparent)',
            }}>
              {tileMsg.text}
            </div>
          )}
          <div style={{
            fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5,
            padding: '6px 10px', borderRadius: 4,
            background: 'color-mix(in srgb, var(--aegis-accent) 5%, transparent)',
            border: '1px solid color-mix(in srgb, var(--aegis-accent) 15%, transparent)',
          }}>
            Aegis-6 uses map tiles from OpenStreetMap to plot device locations and GPS tracks. Many conference and
            enterprise networks block external CDN requests, which leaves the map blank. Downloading tiles ahead of
            time caches them locally so the map renders without any internet access.
          </div>

          {/* Coordinate input */}
          <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end' }}>
            <div style={{ flex: 1 }}>
              <label htmlFor="latitude-input" style={{ fontSize: 10, color: 'var(--aegis-muted)', display: 'block', marginBottom: 2 }}>Latitude</label>
              <input
                id="latitude-input"
                type="text" value={lat} onChange={e => setLat(e.target.value)} placeholder="39.0997"
                style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-text)', border: '1px solid var(--aegis-border)', borderRadius: 4, outline: 'none', fontSize: 11, width: '100%', padding: '4px 8px' }}
              />
            </div>
            <div style={{ flex: 1 }}>
              <label htmlFor="longitude-input" style={{ fontSize: 10, color: 'var(--aegis-muted)', display: 'block', marginBottom: 2 }}>Longitude</label>
              <input
                id="longitude-input"
                type="text" value={lon} onChange={e => setLon(e.target.value)} placeholder="-94.5786"
                style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-text)', border: '1px solid var(--aegis-border)', borderRadius: 4, outline: 'none', fontSize: 11, width: '100%', padding: '4px 8px' }}
              />
            </div>
            <button
              onClick={useGPS} disabled={geolocating}
              title="Use GPS coordinates from sensor"
              style={{ ...PS.btnGhost, fontSize: 10, padding: '4px 8px', whiteSpace: 'nowrap', opacity: geolocating ? 0.5 : 1 }}
            >
              {geolocating ? '...' : 'Use GPS'}
            </button>
          </div>

          {/* Radius slider */}
          <div>
            <label htmlFor="radius-slider" style={{ fontSize: 10, color: 'var(--aegis-muted)' }}>
              Radius: {radius} km
            </label>
            <input
              id="radius-slider"
              type="range" min="0.5" max="5" step="0.5" value={radius}
              onChange={e => { setRadius(parseFloat(e.target.value)); setEstimate(null) }}
              style={{ width: '100%', accentColor: 'var(--aegis-accent)' }}
            />
          </div>

          {/* Actions */}
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <button
              onClick={fetchEstimate} disabled={!lat || !lon}
              style={{ ...PS.btnGhost, fontSize: 10, padding: '4px 10px', opacity: (!lat || !lon) ? 0.4 : 1 }}
            >Estimate Size</button>

            {estimate && (
              <span style={{ fontSize: 10, color: 'var(--aegis-muted)' }}>
                {estimate.tile_count} tiles · ~{estimate.estimated_mb} MB · zoom {estimate.zoom_range[0]}-{estimate.zoom_range[1]}
              </span>
            )}
          </div>

          {/* Download button */}
          {!downloading && (
            <button
              onClick={startDownload} disabled={!lat || !lon}
              style={{
                ...PS.btnPrimary, fontSize: 11, padding: '6px 14px',
                display: 'flex', alignItems: 'center', gap: 6, justifyContent: 'center',
                opacity: (!lat || !lon) ? 0.4 : 1,
              }}
            >
              <IconDownload size={12} />
              Download Map Tiles
            </button>
          )}

          {/* Progress bar */}
          {downloading && (
            <div>
              <div style={{
                display: 'flex', justifyContent: 'space-between', fontSize: 10,
                color: 'var(--aegis-muted)', marginBottom: 4,
              }}>
                <span>Downloading tiles...</span>
                <span>{progress.done} / {progress.total} ({pct}%)</span>
              </div>
              <div style={{
                height: 6, borderRadius: 4, background: 'var(--aegis-bg3)',
                overflow: 'hidden',
              }}>
                <div style={{
                  height: '100%', borderRadius: 4,
                  background: 'var(--aegis-accent)',
                  width: `${pct}%`,
                  transition: 'width 0.3s',
                }} />
              </div>
            </div>
          )}

          {/* Completion */}
          {progress?.status === 'complete' && (
            <div style={{
              fontSize: 10, color: 'var(--aegis-success)', textAlign: 'center',
              padding: '4px 8px', borderRadius: 4,
              background: 'color-mix(in srgb, var(--aegis-success) 10%, transparent)',
            }}>
              Download complete — {progress.done} tiles cached
            </div>
          )}

          {progress?.status === 'error' && (
            <div style={{
              fontSize: 10, color: 'var(--aegis-danger)', textAlign: 'center',
              padding: '4px 8px', borderRadius: 4,
              background: 'color-mix(in srgb, var(--aegis-danger) 10%, transparent)',
            }}>
              {progress.error || 'Download failed'}
            </div>
          )}

          {/* Clear cache */}
          {hasTiles && !downloading && (
            <button
              onClick={clearCache}
              style={{ ...PS.btnGhost, fontSize: 10, padding: '4px 10px', color: 'var(--aegis-danger)', alignSelf: 'flex-start' }}
            >Clear Tile Cache</button>
          )}
        </div>
      )}
    </div>
  )
}
