import { useState, useEffect } from 'react'
import { apiFetch } from '../../hooks/useApi'
import { showToast } from '../ActionToast'
import * as PS from '../panelStyles'
import { IconCheck, IconRadio } from '../Icons'

const FRAME_TYPES = [
  { key: 'beacons', label: 'Beacons' },
  { key: 'probes', label: 'Probes' },
  { key: 'deauth', label: 'Deauth' },
  { key: 'management', label: 'Management' },
  { key: 'data', label: 'Data' },
  { key: 'control', label: 'Control' },
]

const DEVICE_CLASSES = [
  { key: 'ap', label: 'APs' },
  { key: 'client', label: 'Clients' },
  { key: 'mobile', label: 'Mobile' },
  { key: 'iot', label: 'IoT' },
  { key: 'infrastructure', label: 'Infra' },
  { key: 'attack-tool', label: 'Attack Tools' },
  { key: 'unknown', label: 'Unknown' },
]

export function ResumePhase({ onArmed }) {
  const [filters, setFilters] = useState(null)
  const [arming, setArming] = useState(false)
  const [armed, setArmed] = useState(false)

  useEffect(() => {
    (async () => {
      const data = await apiFetch('/api/ingestion-filters', {}, { silent: true })
      if (data) setFilters(data)
    })()
  }, [])

  const armCollection = async () => {
    setArming(true)
    const res = await apiFetch('/api/setup/arm-collection', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    }, { confirm: true, allowHttpError: true })
    setArming(false)
    if (res && res.status !== 'error') {
      setArmed(true)
      showToast('Collection armed — services starting', 'success')
      onArmed?.()
    } else {
      showToast(res?.message || 'Failed to arm collection', 'error')
    }
  }

  const ftActive = filters ? Object.entries(filters.frame_types || {}).filter(([, v]) => v).map(([k]) => k) : []
  const dcActive = filters ? Object.entries(filters.device_classes || {}).filter(([, v]) => v).map(([k]) => k) : []

  return (
    <div style={{
      display: 'flex', flexDirection: 'column', alignItems: 'center',
      justifyContent: 'center', gap: 20, padding: '40px 20px', minHeight: 300,
    }}>
      <div style={{
        width: 56, height: 56, borderRadius: '50%',
        display: 'flex', alignItems: 'center', justifyContent: 'center',
        background: armed
          ? 'color-mix(in srgb, var(--aegis-success) 15%, transparent)'
          : 'color-mix(in srgb, var(--aegis-warning) 15%, transparent)',
        border: `2px solid ${armed ? 'var(--aegis-success)' : 'var(--aegis-warning)'}`,
      }}>
        {armed
          ? <IconCheck size={28} style={{ color: 'var(--aegis-success)' }} />
          : <IconRadio size={28} style={{ color: 'var(--aegis-warning)' }} />
        }
      </div>

      <div style={{ textAlign: 'center' }}>
        <h2 style={{ fontSize: 18, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 8px' }}>
          {armed ? 'Collection Active' : 'Collection Paused'}
        </h2>
        <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 400 }}>
          {armed
            ? 'Aegis-6 is collecting data with your configured filters.'
            : 'Aegis-6 restarted. Collection is paused until you re-arm. Review your filters and arm when ready.'
          }
        </p>
      </div>

      {/* Current filter summary */}
      {filters && !armed && (
        <div style={{
          ...PS.card, padding: '12px 16px', width: '100%', maxWidth: 400,
        }}>
          <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 8 }}>
            Current Ingestion Filters
          </div>
          <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginBottom: 4 }}>
            <strong style={{ color: 'var(--aegis-text)' }}>Frame types:</strong>{' '}
            {ftActive.length === FRAME_TYPES.length ? 'All' : ftActive.length === 0 ? 'None' : ftActive.join(', ')}
          </div>
          <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginBottom: 4 }}>
            <strong style={{ color: 'var(--aegis-text)' }}>Device classes:</strong>{' '}
            {dcActive.length === DEVICE_CLASSES.length ? 'All' : dcActive.length === 0 ? 'None' : dcActive.join(', ')}
          </div>
          <div style={{ fontSize: 10, color: 'var(--aegis-muted)' }}>
            <strong style={{ color: 'var(--aegis-text)' }}>BLE:</strong>{' '}
            {filters.ble_enabled ? 'Enabled' : 'Disabled'}
          </div>
        </div>
      )}

      {!armed && (
        <button
          onClick={armCollection}
          disabled={arming}
          style={{
            ...PS.btnPrimary,
            padding: '10px 32px',
            fontSize: 13,
            opacity: arming ? 0.6 : 1,
          }}
        >
          {arming ? 'Arming...' : 'Arm Collection'}
        </button>
      )}
    </div>
  )
}
