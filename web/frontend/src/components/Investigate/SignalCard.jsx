import { SignalSparkline } from '../DevicePanel/SignalCharts'
import { useUIStore } from '../../stores/uiStore'
import { useHuntStore } from '../../stores/huntStore'
import { bandLabel } from '../../utils/wifi'

/**
 * Signal card: RF at a glance + Hunt button.
 */
export function SignalCard({ detail }) {
  const enterHunt = useUIStore(s => s.enterHunt)
  const signals = detail.signal_history ?? []
  const latest = signals.length > 0 ? signals[signals.length - 1] : null

  const handleHunt = () => {
    useHuntStore.getState().setMac(detail.bssid)
    enterHunt(detail.bssid)
  }

  return (
    <div className="card signal-card">
      <div className="flex items-center justify-between mb-2">
        <h3 className="card-title" style={{ margin: 0 }}>Signal</h3>
        <button
          className="px-3 py-1.5 rounded text-xs font-bold"
          style={{ background: 'var(--aegis-accent-bg)', color: '#fff' }}
          onClick={handleHunt}
        >
          Hunt This Device
        </button>
      </div>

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
