import { SignalSparkline } from '../DevicePanel/SignalCharts'
import { bandLabel } from '../../utils/wifi'

/**
 * Signal card: RF at a glance.
 */
export function SignalCard({ detail }) {
  const signals = detail.signal_history ?? []
  const latest = signals.length > 0 ? signals[signals.length - 1] : null

  return (
    <div className="card signal-card">
      <h3 className="card-title">Signal</h3>

      <SignalSparkline signalHistory={signals} />

      <div className="grid grid-cols-4 gap-2 mt-2">
        <Stat label="RSSI" value={latest != null ? `${latest} dBm` : '--'} />
        <Stat label="Zone" value={zoneLabel(latest)} />
        <Stat label="Channel" value={detail.channel ?? '--'} />
        <Stat label="Band" value={bandLabel(detail.channel)} />
      </div>
    </div>
  )
}

function Stat({ label, value }) {
  return (
    <div className="text-center">
      <div className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>{label}</div>
      <div className="text-xs font-medium" style={{ color: 'var(--aegis-text)' }}>{value}</div>
    </div>
  )
}

function zoneLabel(rssi) {
  if (rssi == null) return '--'
  if (rssi > -50) return 'NEAR'
  if (rssi > -70) return 'MEDIUM'
  if (rssi > -85) return 'FAR'
  return 'VERY FAR'
}
