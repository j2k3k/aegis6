import { useDeviceStore } from '../../stores/deviceStore'
import { SignalSparkline, JitterSparkline } from '../DevicePanel/SignalCharts'
import { SignalTrackHistogram } from '../DevicePanel/SignalTrackHistogram'
import { BearingDisplay } from '../DevicePanel/BearingDisplay'
import { useEventStore } from '../../stores/eventStore'

/**
 * Deep-dive signal tab: full signal history, jitter, histogram, bearing.
 */
export function SignalDetailPane({ target }) {
  const detail = useDeviceStore(s => s.selectedDetail)
  const huntTelemetry = useEventStore(s => s.huntTelemetry)

  if (!detail) {
    return (
      <div className="card quiet">
        <p className="empty-state">Loading signal data...</p>
      </div>
    )
  }

  const signals = detail.signal_history ?? []
  const airsnitch = detail.airsnitch || {}
  const jitter = detail.jitter
  const bearing = huntTelemetry?.bearing

  return (
    <div>
      {/* Signal history (larger) */}
      <div className="card mb-3">
        <h3 className="card-title">Signal History</h3>
        {signals.length > 0 ? (
          <div style={{ height: 120 }}>
            <SignalSparkline signalHistory={signals} />
          </div>
        ) : (
          <p className="empty-state">No signal data collected</p>
        )}
      </div>

      {/* Signal track histogram */}
      {detail.signal_track && (
        <div className="card mb-3">
          <h3 className="card-title">Signal Track</h3>
          <SignalTrackHistogram track={detail.signal_track} />
        </div>
      )}

      {/* Jitter analysis */}
      {jitter && (
        <div className="card mb-3">
          <h3 className="card-title">Beacon Jitter</h3>
          <JitterSparkline jitter={jitter} />
        </div>
      )}

      {/* Airsnitch data */}
      {(airsnitch.sn_anomalies > 0 || airsnitch.rssi_jumps > 0) && (
        <div className="card mb-3">
          <h3 className="card-title">Sequence Analysis</h3>
          <div className="grid grid-cols-2 gap-4 text-xs">
            <div>
              <span style={{ color: 'var(--aegis-muted)' }}>SN Anomalies: </span>
              <span style={{ color: airsnitch.sn_anomalies > 0 ? 'var(--aegis-warning)' : 'var(--aegis-text)' }}>
                {airsnitch.sn_anomalies}
              </span>
            </div>
            <div>
              <span style={{ color: 'var(--aegis-muted)' }}>RSSI Jumps: </span>
              <span style={{ color: airsnitch.rssi_jumps > 0 ? 'var(--aegis-warning)' : 'var(--aegis-text)' }}>
                {airsnitch.rssi_jumps}
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Bearing display (if hunt data available) */}
      {bearing && bearing.estimated_bearing != null && (
        <div className="card">
          <h3 className="card-title">Bearing</h3>
          <BearingDisplay bearing={bearing} />
        </div>
      )}
    </div>
  )
}
