import { useDeviceStore } from '../../stores/deviceStore'
import { SignalSparkline, JitterSparkline } from '../DevicePanel/SignalCharts'
import { SignalTrackHistogram } from '../DevicePanel/SignalTrackHistogram'
import { BearingDisplay } from '../DevicePanel/BearingDisplay'
import { useEventStore } from '../../stores/eventStore'
import { bandLabel } from '../../utils/wifi'

/**
 * Deep-dive signal tab: full signal history, statistics, track analysis,
 * beacon jitter, clock skew, sequence analysis, and bearing.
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
  const jitter = detail.beacon_jitter
  const bearing = huntTelemetry?.bearing
  const tracks = detail.signal_tracks
  const clockSkew = detail.clock_skew

  // Compute stats from signal history
  const stats = computeSignalStats(signals)

  return (
    <div>
      {/* Signal history chart (larger than overview) */}
      <div className="card mb-3">
        <h3 className="card-title">Signal History</h3>
        {signals.length > 0 ? (
          <>
            <div style={{ height: 140 }}>
              <SignalSparkline signalHistory={signals} />
            </div>
            <div className="grid grid-cols-6 gap-2 mt-3 pt-3" style={{ borderTop: '1px solid var(--aegis-border)' }}>
              <Stat label="Current" value={`${stats.current} dBm`} />
              <Stat label="Mean" value={`${stats.mean} dBm`} />
              <Stat label="Min" value={`${stats.min} dBm`} />
              <Stat label="Max" value={`${stats.max} dBm`} />
              <Stat label="Std Dev" value={`${stats.stdDev} dB`} />
              <Stat label="Samples" value={stats.count} />
            </div>
          </>
        ) : (
          <p className="empty-state">No signal data collected</p>
        )}
      </div>

      {/* RF Environment */}
      <div className="card mb-3">
        <h3 className="card-title">RF Environment</h3>
        <div className="grid grid-cols-2 gap-4">
          <div>
            <Row label="Channel" value={detail.channel ?? '--'} />
            <Row label="Band" value={bandLabel(detail.channel)} />
            <Row label="Channels Seen" value={
              detail.channels_seen?.length > 0
                ? detail.channels_seen.join(', ')
                : detail.channel?.toString() ?? '--'
            } />
            <Row label="WiFi Generation" value={detail.he_capable ? 'WiFi 6 (HE)' : 'Legacy'} />
          </div>
          <div>
            <Row label="Security" value={detail.security ?? '--'} />
            <Row label="Frame Count" value={detail.frame_count ?? signals.length} />
            <Row label="Zone" value={zoneLabel(stats.current)} />
            <Row label="Estimated Distance"
              value={stats.current != null ? `~${estimateDistance(stats.current)} ft` : '--'}
              muted />
          </div>
        </div>
      </div>

      {/* Signal Track Analysis */}
      {tracks && (
        <div className="card mb-3">
          <h3 className="card-title flex items-center gap-2">
            Signal Track Analysis
            {tracks.is_multi_track && (
              <span className="text-[9px] font-bold px-1.5 py-0.5 rounded"
                    style={{ background: '#ef444433', color: '#ef4444' }}>
                MULTI-TRACK
              </span>
            )}
          </h3>

          {tracks.histogram && tracks.histogram.length > 0 && (
            <SignalTrackHistogram track={tracks} />
          )}

          <div className="mt-3 pt-2" style={{ borderTop: '1px solid var(--aegis-border)' }}>
            <Row label="Track Count" value={tracks.track_count ?? 1} />
            <Row label="Total Samples" value={tracks.sample_count ?? '--'} />
            {tracks.is_multi_track && (
              <Row label="Max Track Separation" value={`${tracks.max_separation ?? 0} dB`}
                   warn={tracks.max_separation > 10} />
            )}
            <Row label="Noise Samples" value={tracks.noise_count ?? 0}
                 warn={tracks.noise_count > 0} />
          </div>

          {/* Cluster details */}
          {tracks.clusters?.length > 0 && (
            <div className="mt-3 pt-2" style={{ borderTop: '1px solid var(--aegis-border)' }}>
              <div className="text-[10px] font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>
                Signal Clusters
              </div>
              {tracks.clusters.map((c, i) => (
                <div key={i} className="flex items-center gap-3 py-1 text-[11px]">
                  <span className="font-mono font-medium" style={{
                    color: i === 0 ? 'var(--aegis-accent-text)' : 'var(--aegis-muted)',
                    minWidth: 24
                  }}>
                    #{i + 1}
                  </span>
                  <span style={{ color: 'var(--aegis-text)' }}>
                    {c.center?.toFixed(1)} dBm
                  </span>
                  <span style={{ color: 'var(--aegis-muted)' }}>
                    [{c.min} to {c.max}]
                  </span>
                  <span style={{ color: 'var(--aegis-muted)' }}>
                    std={c.std?.toFixed(1)}
                  </span>
                  <span style={{ color: 'var(--aegis-muted)' }}>
                    {c.pct}% ({c.size} frames)
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Beacon Jitter Analysis */}
      {jitter && (
        <div className="card mb-3">
          <h3 className="card-title flex items-center gap-2">
            Beacon Timing
            {jitter.is_software_ap && (
              <span className="text-[9px] font-bold px-1.5 py-0.5 rounded"
                    style={{ background: '#f9731633', color: '#f97316' }}>
                SOFTWARE AP SUSPECTED
              </span>
            )}
          </h3>
          {jitter.intervals_ms?.length > 0 && (
            <div style={{ height: 80 }}>
              <JitterSparkline jitter={jitter} />
            </div>
          )}
          <div className="grid grid-cols-3 gap-4 mt-2">
            <Stat label="Mean Interval" value={`${jitter.mean_interval_ms?.toFixed(1)} ms`} />
            <Stat label="Std Dev" value={`${jitter.std_dev_ms?.toFixed(2)} ms`} />
            <Stat label="Samples" value={jitter.sample_count} />
          </div>
        </div>
      )}

      {/* Clock Skew Analysis */}
      {clockSkew && clockSkew.sample_count > 0 && (
        <div className="card mb-3">
          <h3 className="card-title">Clock Skew</h3>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <Row label="Drift Rate" value={`${clockSkew.ppm} PPM`} />
              <Row label="R-squared" value={clockSkew.r_squared?.toFixed(4)}
                   warn={clockSkew.r_squared < 0.9} />
            </div>
            <div>
              <Row label="Jitter" value={`${clockSkew.jitter_us} us`}
                   warn={clockSkew.jitter_us > 50} />
              <Row label="TSF Samples" value={clockSkew.sample_count} />
            </div>
          </div>
        </div>
      )}

      {/* Sequence Number & RSSI Analysis */}
      <div className="card mb-3">
        <h3 className="card-title">Sequence Analysis</h3>
        <div className="grid grid-cols-2 gap-4">
          <div>
            <Row label="SN Anomalies" value={airsnitch.sn_anomalies ?? 0}
                 warn={airsnitch.sn_anomalies > 0} />
            <Row label="RSSI Jumps" value={airsnitch.rssi_jumps ?? 0}
                 warn={airsnitch.rssi_jumps > 0} />
          </div>
          <div>
            <Row label="Multi-BSSID" value={
              airsnitch.multi_bssid?.length > 0
                ? airsnitch.multi_bssid.join(', ')
                : 'None'
            } warn={airsnitch.multi_bssid?.length > 0} />
            <Row label="Broadcast Rate (60s)" value={`${airsnitch.broadcast_rate_60s ?? 0} frames`} />
          </div>
        </div>
      </div>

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

function Stat({ label, value }) {
  return (
    <div className="text-center">
      <div className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>{label}</div>
      <div className="text-xs font-mono font-medium" style={{ color: 'var(--aegis-text)' }}>{value}</div>
    </div>
  )
}

function Row({ label, value, warn = false, muted = false }) {
  return (
    <div className="flex justify-between py-1 text-[11px]" style={{ borderBottom: '1px solid var(--aegis-border)' }}>
      <span style={{ color: 'var(--aegis-muted)' }}>{label}</span>
      <span className="font-mono" style={{
        color: warn ? 'var(--aegis-warning, #f97316)' : muted ? 'var(--aegis-muted)' : 'var(--aegis-text)'
      }}>
        {value}
      </span>
    </div>
  )
}

function zoneLabel(rssi) {
  if (rssi == null) return '--'
  if (rssi > -50) return 'NEAR (<15 ft)'
  if (rssi > -60) return 'CLOSE (15-30 ft)'
  if (rssi > -70) return 'MEDIUM (30-80 ft)'
  if (rssi > -80) return 'FAR (80-150 ft)'
  if (rssi > -85) return 'VERY FAR (150-250 ft)'
  return 'EXTREME (>250 ft)'
}

function estimateDistance(rssi) {
  if (rssi == null) return '--'
  // Free-space path loss estimate at 5GHz, rough approximation
  const d = Math.pow(10, (-rssi - 40) / 20) * 3.28
  return Math.round(d)
}

function computeSignalStats(signals) {
  if (!signals.length) return { current: null, mean: '--', min: '--', max: '--', stdDev: '--', count: 0 }
  const current = signals[signals.length - 1]
  const sum = signals.reduce((a, b) => a + b, 0)
  const mean = sum / signals.length
  const min = Math.min(...signals)
  const max = Math.max(...signals)
  const variance = signals.reduce((a, b) => a + (b - mean) ** 2, 0) / signals.length
  const stdDev = Math.sqrt(variance)
  return {
    current,
    mean: mean.toFixed(1),
    min,
    max,
    stdDev: stdDev.toFixed(1),
    count: signals.length,
  }
}
