import { useState, useEffect } from 'react'
import { apiFetch } from '../../hooks/useApi'
import { useDeviceStore } from '../../stores/deviceStore'
import { showToast } from '../ActionToast'

const FRAME_TYPES = [
  { key: 'beacons', label: 'Beacons' },
  { key: 'probes', label: 'Probes' },
  { key: 'deauth', label: 'Deauth / Disassoc' },
  { key: 'management', label: 'Other Management' },
  { key: 'data', label: 'Data Frames' },
  { key: 'control', label: 'Control Frames' },
]

const DEVICE_CLASSES = [
  { key: 'ap', label: 'Access Points' },
  { key: 'client', label: 'Clients' },
  { key: 'mobile', label: 'Mobile' },
  { key: 'iot', label: 'IoT' },
  { key: 'infrastructure', label: 'Infrastructure' },
  { key: 'attack-tool', label: 'Attack Tools' },
  { key: 'unknown', label: 'Unknown' },
]

const PRESETS = [
  { key: 'full_spectrum', label: 'Full Spectrum' },
  { key: 'rogue_ap_hunt', label: 'Rogue AP Hunt' },
  { key: 'rogue_mesh_detection', label: 'Rogue Mesh' },
  { key: 'attack_detection', label: 'Attack Detection' },
  { key: 'client_tracking', label: 'Client Tracking' },
]

export function IngestionFiltersPanel() {
  const ingestionFilters = useDeviceStore(s => s.ingestionFilters)
  const setIngestionFilters = useDeviceStore(s => s.setIngestionFilters)
  const fetchIngestionFilters = useDeviceStore(s => s.fetchIngestionFilters)
  const [saving, setSaving] = useState(false)

  useEffect(() => { fetchIngestionFilters() }, [fetchIngestionFilters])

  const toggleFrameType = async (key) => {
    if (!ingestionFilters) return
    const updated = {
      ...ingestionFilters,
      frame_types: {
        ...ingestionFilters.frame_types,
        [key]: !ingestionFilters.frame_types[key],
      },
    }
    setIngestionFilters(updated)
    const res = await apiFetch('/api/ingestion-filters', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ frame_types: { [key]: updated.frame_types[key] } }),
    }, { confirm: true, silent: true })
    if (!res || res.error) {
      showToast('Failed to update filter', 'error')
      fetchIngestionFilters() // revert
    }
  }

  const toggleDeviceClass = async (key) => {
    if (!ingestionFilters) return
    const updated = {
      ...ingestionFilters,
      device_classes: {
        ...ingestionFilters.device_classes,
        [key]: !ingestionFilters.device_classes[key],
      },
    }
    setIngestionFilters(updated)
    const res = await apiFetch('/api/ingestion-filters', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_classes: { [key]: updated.device_classes[key] } }),
    }, { confirm: true, silent: true })
    if (!res || res.error) {
      showToast('Failed to update filter', 'error')
      fetchIngestionFilters()
    }
  }

  const toggleBle = async () => {
    if (!ingestionFilters) return
    const updated = { ...ingestionFilters, ble_enabled: !ingestionFilters.ble_enabled }
    setIngestionFilters(updated)
    const res = await apiFetch('/api/ingestion-filters', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ble_enabled: updated.ble_enabled }),
    }, { confirm: true, silent: true })
    if (!res || res.error) {
      showToast('Failed to update filter', 'error')
      fetchIngestionFilters()
    }
  }

  const applyPreset = async (presetKey) => {
    setSaving(true)
    const res = await apiFetch('/api/ingestion-preset/apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ preset: presetKey }),
    }, { confirm: true, allowHttpError: true })
    setSaving(false)
    if (res && !res.error) {
      showToast(`Applied ${presetKey} preset`, 'success')
      fetchIngestionFilters()
    } else {
      showToast(res?.error || 'Failed to apply preset', 'error')
    }
  }

  if (!ingestionFilters) {
    return (
      <div className="text-sm" style={{ color: 'var(--aegis-muted)' }}>
        Loading ingestion filters...
      </div>
    )
  }

  const ftOn = Object.values(ingestionFilters.frame_types || {}).filter(Boolean).length
  const dcOn = Object.values(ingestionFilters.device_classes || {}).filter(Boolean).length

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h3 className="text-sm font-semibold mb-1" style={{ color: 'var(--aegis-text)' }}>
          Ingestion Filters
        </h3>
        <p className="text-[11px] mb-3" style={{ color: 'var(--aegis-muted)', lineHeight: 1.5 }}>
          Control what gets processed and written to the database. Changes take effect immediately on the next packet.
          PCAP capture remains unfiltered.
        </p>
      </div>

      {/* Quick presets */}
      <div>
        <div className="text-[11px] font-semibold mb-2" style={{ color: 'var(--aegis-text)' }}>
          Quick Presets
        </div>
        <div className="flex flex-wrap gap-1.5">
          {PRESETS.map(p => (
            <button
              key={p.key}
              onClick={() => applyPreset(p.key)}
              disabled={saving}
              className="px-2.5 py-1 text-[10px] rounded border font-medium"
              style={{
                background: 'var(--aegis-bg)',
                borderColor: 'var(--aegis-border)',
                color: 'var(--aegis-accent)',
                opacity: saving ? 0.5 : 1,
              }}
            >
              {p.label}
            </button>
          ))}
        </div>
      </div>

      {/* Frame types */}
      <div>
        <div className="text-[11px] font-semibold mb-2" style={{ color: 'var(--aegis-text)' }}>
          Frame Types ({ftOn}/{FRAME_TYPES.length})
        </div>
        <div className="grid grid-cols-2 gap-x-4 gap-y-1">
          {FRAME_TYPES.map(ft => (
            <label key={ft.key} className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={ingestionFilters.frame_types?.[ft.key] ?? true}
                onChange={() => toggleFrameType(ft.key)}
                style={{ accentColor: 'var(--aegis-accent)' }}
              />
              <span className="text-[11px]" style={{ color: 'var(--aegis-text)' }}>{ft.label}</span>
            </label>
          ))}
        </div>
      </div>

      {/* Device classes */}
      <div>
        <div className="text-[11px] font-semibold mb-2" style={{ color: 'var(--aegis-text)' }}>
          Device Classes ({dcOn}/{DEVICE_CLASSES.length})
        </div>
        <div className="grid grid-cols-2 gap-x-4 gap-y-1">
          {DEVICE_CLASSES.map(dc => (
            <label key={dc.key} className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={ingestionFilters.device_classes?.[dc.key] ?? true}
                onChange={() => toggleDeviceClass(dc.key)}
                style={{ accentColor: 'var(--aegis-accent)' }}
              />
              <span className="text-[11px]" style={{ color: 'var(--aegis-text)' }}>{dc.label}</span>
            </label>
          ))}
        </div>
      </div>

      {/* BLE toggle */}
      <label className="flex items-center gap-2 cursor-pointer">
        <input
          type="checkbox"
          checked={ingestionFilters.ble_enabled ?? true}
          onChange={toggleBle}
          style={{ accentColor: 'var(--aegis-accent)' }}
        />
        <span className="text-[11px] font-semibold" style={{ color: 'var(--aegis-text)' }}>
          BLE Scanning
        </span>
      </label>
    </div>
  )
}
