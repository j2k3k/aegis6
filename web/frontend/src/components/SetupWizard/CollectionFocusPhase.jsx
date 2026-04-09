import { useState } from 'react'
import * as PS from '../panelStyles'
import { IconCheck, IconRadio, IconSettings, IconLock, IconUsers, IconBuilding } from '../Icons'

const PRESETS = [
  { key: 'full_spectrum', label: 'Full Spectrum', icon: 'radio',
    desc: 'Ingest everything — all frame types and device classes. Maximum visibility, highest DB load.' },
  { key: 'rogue_ap_hunt', label: 'Rogue AP Hunt', icon: 'lock',
    desc: 'Beacons + deauth only, APs and attack tools. Focused rogue AP detection with minimal noise.' },
  { key: 'rogue_mesh_detection', label: 'Rogue Mesh Detection', icon: 'building',
    desc: 'Beacons + deauth + management, APs + IoT + infrastructure + attack tools + BLE. Designed for mesh rogue device detection.' },
  { key: 'attack_detection', label: 'Attack Detection', icon: 'lock',
    desc: 'Beacons + deauth + management frames from APs and attack tools. Focused on threat activity.' },
  { key: 'client_tracking', label: 'Client Tracking', icon: 'users',
    desc: 'Probes + data frames from clients and mobile devices. Track device behavior and movement.' },
  { key: 'custom', label: 'Custom', icon: 'settings',
    desc: 'Pick exactly which frame types and device classes to ingest.' },
]

const FRAME_TYPES = [
  { key: 'beacons', label: 'Beacons', desc: 'AP announcements (subtype 8)' },
  { key: 'probes', label: 'Probes', desc: 'Probe requests & responses' },
  { key: 'deauth', label: 'Deauth / Disassoc', desc: 'Disconnection frames' },
  { key: 'management', label: 'Other Management', desc: 'Assoc, auth, action frames' },
  { key: 'data', label: 'Data', desc: 'Data frames + EAPOL' },
  { key: 'control', label: 'Control', desc: 'Control frames (trigger, ACK)' },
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

const iconMap = {
  lock: IconLock,
  building: IconBuilding,
  users: IconUsers,
  radio: IconRadio,
  settings: IconSettings,
}

// Preset filter definitions (must match config_schema.py INGESTION_PRESETS)
const PRESET_FILTERS = {
  full_spectrum: {
    frame_types: { beacons: true, probes: true, deauth: true, management: true, data: true, control: true },
    device_classes: { ap: true, client: true, mobile: true, iot: true, infrastructure: true, 'attack-tool': true, unknown: true },
    ble_enabled: true,
  },
  rogue_ap_hunt: {
    frame_types: { beacons: true, probes: false, deauth: true, management: false, data: false, control: false },
    device_classes: { ap: true, client: false, mobile: false, iot: false, infrastructure: true, 'attack-tool': true, unknown: false },
    ble_enabled: false,
  },
  rogue_mesh_detection: {
    frame_types: { beacons: true, probes: false, deauth: true, management: true, data: false, control: false },
    device_classes: { ap: true, client: false, mobile: false, iot: true, infrastructure: true, 'attack-tool': true, unknown: false },
    ble_enabled: true,
  },
  attack_detection: {
    frame_types: { beacons: true, probes: false, deauth: true, management: true, data: false, control: false },
    device_classes: { ap: true, client: false, mobile: false, iot: false, infrastructure: false, 'attack-tool': true, unknown: true },
    ble_enabled: false,
  },
  client_tracking: {
    frame_types: { beacons: false, probes: true, deauth: false, management: false, data: true, control: false },
    device_classes: { ap: false, client: true, mobile: true, iot: false, infrastructure: false, 'attack-tool': false, unknown: true },
    ble_enabled: true,
  },
}

export function CollectionFocusPhase({
  selectedPreset,
  filters,
  onSelectPreset,
  onToggleFrameType,
  onToggleDeviceClass,
  onToggleBle,
}) {
  const isCustom = selectedPreset === 'custom'

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ textAlign: 'center', padding: '4px 0' }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
          Collection Focus
        </h2>
        <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 440, margin: '0 auto' }}>
          Choose what to collect. Filtered packets are dropped before the database — reducing load
          while PCAP capture remains unfiltered for later replay.
        </p>
      </div>

      {/* Preset cards */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        {PRESETS.map(preset => (
          <div
            key={preset.key}
            onClick={() => onSelectPreset(preset.key)}
            style={{
              ...PS.card,
              padding: '10px 14px',
              cursor: 'pointer',
              transition: 'all 0.15s',
              borderColor: selectedPreset === preset.key ? 'var(--aegis-accent)' : 'var(--aegis-border)',
              background: selectedPreset === preset.key ? 'color-mix(in srgb, var(--aegis-accent-bg) 8%, var(--aegis-bg2))' : 'var(--aegis-bg2)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
              <div style={{
                fontSize: 18, lineHeight: 1, flexShrink: 0,
                color: selectedPreset === preset.key ? 'var(--aegis-accent)' : 'var(--aegis-muted)',
                display: 'flex', alignItems: 'center',
              }}>
                {iconMap[preset.icon] && iconMap[preset.icon]({ size: 18 })}
              </div>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 2 }}>
                  {preset.label}
                </div>
                <div style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.4 }}>
                  {preset.desc}
                </div>
              </div>
              <div style={{
                width: 18, height: 18, borderRadius: 4, flexShrink: 0,
                border: `2px solid ${selectedPreset === preset.key ? 'var(--aegis-accent)' : 'var(--aegis-border)'}`,
                background: selectedPreset === preset.key ? 'var(--aegis-accent)' : 'transparent',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
              }}>
                {selectedPreset === preset.key && <IconCheck size={10} style={{ color: 'var(--aegis-on-color)' }} />}
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Custom filter grid — shown when custom is selected OR for any preset as read-only summary */}
      {(isCustom || selectedPreset) && filters && (
        <div style={{
          ...PS.card, padding: '14px',
          opacity: isCustom ? 1 : 0.7,
          pointerEvents: isCustom ? 'auto' : 'none',
        }}>
          <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 10 }}>
            {isCustom ? 'Frame Types' : 'Active Filters'}
          </div>

          {/* Frame types */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '6px 16px', marginBottom: 12 }}>
            {FRAME_TYPES.map(ft => (
              <label key={ft.key} style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: isCustom ? 'pointer' : 'default' }}>
                <input
                  type="checkbox"
                  checked={filters.frame_types?.[ft.key] ?? true}
                  onChange={() => isCustom && onToggleFrameType(ft.key)}
                  style={{ accentColor: 'var(--aegis-accent)', cursor: isCustom ? 'pointer' : 'default' }}
                />
                <span style={{ fontSize: 11, color: 'var(--aegis-text)' }}>{ft.label}</span>
              </label>
            ))}
          </div>

          <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 8 }}>
            Device Classes
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '6px 16px', marginBottom: 10 }}>
            {DEVICE_CLASSES.map(dc => (
              <label key={dc.key} style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: isCustom ? 'pointer' : 'default' }}>
                <input
                  type="checkbox"
                  checked={filters.device_classes?.[dc.key] ?? true}
                  onChange={() => isCustom && onToggleDeviceClass(dc.key)}
                  style={{ accentColor: 'var(--aegis-accent)', cursor: isCustom ? 'pointer' : 'default' }}
                />
                <span style={{ fontSize: 11, color: 'var(--aegis-text)' }}>{dc.label}</span>
              </label>
            ))}
          </div>

          {/* BLE toggle */}
          <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: isCustom ? 'pointer' : 'default' }}>
            <input
              type="checkbox"
              checked={filters.ble_enabled ?? true}
              onChange={() => isCustom && onToggleBle()}
              style={{ accentColor: 'var(--aegis-accent)', cursor: isCustom ? 'pointer' : 'default' }}
            />
            <span style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-text)' }}>BLE Scanning</span>
          </label>
        </div>
      )}

      {/* Summary badge */}
      {filters && (
        <div style={{
          padding: '6px 14px', borderRadius: 6, fontSize: 10,
          background: 'var(--aegis-bg2)',
          border: '1px solid var(--aegis-border)',
          color: 'var(--aegis-muted)',
          textAlign: 'center', lineHeight: 1.5,
        }}>
          {(() => {
            const ft = Object.values(filters.frame_types || {}).filter(Boolean).length
            const dc = Object.values(filters.device_classes || {}).filter(Boolean).length
            return (
              <span>
                <strong style={{ color: 'var(--aegis-text)' }}>{ft}</strong> of {FRAME_TYPES.length} frame types
                {' · '}
                <strong style={{ color: 'var(--aegis-text)' }}>{dc}</strong> of {DEVICE_CLASSES.length} device classes
                {filters.ble_enabled ? ' · BLE on' : ' · BLE off'}
              </span>
            )
          })()}
        </div>
      )}
    </div>
  )
}

// Export for use by parent wizard
export { PRESET_FILTERS }
