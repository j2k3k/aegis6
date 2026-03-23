import { memo, useMemo, useState, useCallback } from 'react'
import { useEventStore } from '../../stores/eventStore'
import { useDeviceStore } from '../../stores/deviceStore'
import {
  LineChart, Line, BarChart, Bar, XAxis, YAxis, Tooltip,
  ResponsiveContainer, CartesianGrid, Legend, Cell,
} from 'recharts'

// Note: These use hardcoded hex values because Recharts renders to SVG which cannot resolve CSS variables.
// If theme colors change, update these values to match the corresponding --aegis-* variables.
const RISK_COLORS = {
  '0-19': '#22c55e', // matches --aegis-success
  '20-39': '#84cc16',
  '40-59': '#f59e0b', // matches --aegis-warning
  '60-79': '#f97316',
  '80-100': '#ef4444', // matches --aegis-danger
}

// Note: These use hardcoded hex values because Recharts renders to SVG which cannot resolve CSS variables.
// If theme colors change, update these values to match the corresponding --aegis-* variables.
const SEVERITY_COLORS = {
  CRITICAL: '#ef4444', // matches --aegis-danger
  HIGH: '#f97316',
  MEDIUM: '#f59e0b', // matches --aegis-warning
  LOW: '#22c55e', // matches --aegis-success
}

const TIMEFRAMES = [
  { label: '5m', seconds: 300 },
  { label: '15m', seconds: 900 },
  { label: '1h', seconds: 3600 },
  { label: 'All', seconds: Infinity },
]

const tooltipStyle = {
  background: 'var(--aegis-bg2)',
  border: '1px solid var(--aegis-border)',
  borderRadius: '4px',
  fontSize: '10px',
  color: 'var(--aegis-text)',
}

const axisTickStyle = { fontSize: 9, fill: 'var(--aegis-muted)' }

function SectionHeader({ title, subtitle }) {
  return (
    <div className="flex items-baseline gap-2 mb-1.5">
      <span className="text-[11px] font-semibold" style={{ color: 'var(--aegis-text)' }}>{title}</span>
      {subtitle && <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>{subtitle}</span>}
    </div>
  )
}

function TimeframeSelector({ value, onChange }) {
  return (
    <div className="flex gap-0.5">
      {TIMEFRAMES.map(tf => (
        <button key={tf.label}
                onClick={() => onChange(tf.seconds)}
                className="px-1.5 py-0.5 text-[9px] rounded font-medium"
                style={{
                  background: value === tf.seconds ? 'var(--aegis-accent)' : 'var(--aegis-bg3)',
                  color: value === tf.seconds ? '#fff' : 'var(--aegis-muted)',
                  border: '1px solid var(--aegis-border)',
                }}>
          {tf.label}
        </button>
      ))}
    </div>
  )
}

function CustomRiskTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const d = payload[0].payload
  return (
    <div className="px-2 py-1 rounded text-[10px]" style={tooltipStyle}>
      <div className="font-bold" style={{ color: payload[0].fill }}>{d.range}</div>
      <div>{d.count} device{d.count !== 1 ? 's' : ''}</div>
      {d.devices?.length > 0 && (
        <div className="mt-0.5 pt-0.5" style={{ borderTop: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
          {d.devices.slice(0, 5).map((dev, i) => (
            <div key={i}>{dev.vendor || dev.bssid} ({dev.score})</div>
          ))}
          {d.devices.length > 5 && <div>+{d.devices.length - 5} more</div>}
        </div>
      )}
    </div>
  )
}

function CustomSignalTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const d = payload[0].payload
  return (
    <div className="px-2 py-1 rounded text-[10px]" style={tooltipStyle}>
      <div className="font-bold">{d.time}</div>
      {d.signal != null && <div style={{ color: 'var(--aegis-accent)' }}>Signal: {d.signal} dBm</div>}
      {d.jitter != null && <div style={{ color: 'var(--aegis-warning)' }}>Jitter: {d.jitter} ms</div>}
    </div>
  )
}

// Memoized chart wrappers — only re-render when their specific data changes
const SignalChart = memo(function SignalChart({ data }) {
  if (data.length === 0) return (
    <div className="text-xs text-center py-6" style={{ color: 'var(--aegis-muted)' }}>No signal data yet</div>
  )
  return (
    <ResponsiveContainer width="100%" height={120}>
      <LineChart data={data}>
        <CartesianGrid strokeDasharray="3 3" stroke="var(--aegis-border)" />
        <XAxis dataKey="time" tick={axisTickStyle} interval="preserveStartEnd" />
        <YAxis tick={axisTickStyle} width={40}
               label={{ value: 'dBm', angle: -90, position: 'insideLeft', offset: 5,
                        style: { fontSize: 9, fill: 'var(--aegis-muted)' } }} />
        <Tooltip content={<CustomSignalTooltip />} />
        <Legend wrapperStyle={{ fontSize: 9, paddingTop: 4 }} />
        <Line type="monotone" dataKey="signal" name="Signal (dBm)"
              stroke="var(--aegis-accent)" strokeWidth={1.5} dot={false} />
        <Line type="monotone" dataKey="jitter" name="Jitter (ms)"
              stroke="var(--aegis-warning)" strokeWidth={1} dot={false} strokeDasharray="4 2" />
      </LineChart>
    </ResponsiveContainer>
  )
})

const RiskChart = memo(function RiskChart({ data, onBarClick }) {
  if (data.every(d => d.count === 0)) return (
    <div className="text-xs text-center py-6" style={{ color: 'var(--aegis-muted)' }}>No risk data yet</div>
  )
  return (
    <ResponsiveContainer width="100%" height={100}>
      <BarChart data={data}>
        <CartesianGrid strokeDasharray="3 3" stroke="var(--aegis-border)" vertical={false} />
        <XAxis dataKey="range" tick={axisTickStyle}
               label={{ value: 'Score Range', position: 'insideBottom', offset: -2,
                        style: { fontSize: 8, fill: 'var(--aegis-muted)' } }} />
        <YAxis tick={axisTickStyle} width={25} allowDecimals={false}
               label={{ value: 'Devices', angle: -90, position: 'insideLeft', offset: 5,
                        style: { fontSize: 8, fill: 'var(--aegis-muted)' } }} />
        <Tooltip content={<CustomRiskTooltip />} />
        <Bar dataKey="count" radius={[3, 3, 0, 0]} cursor="pointer"
             onClick={(data) => onBarClick(data)}>
          {data.map((entry) => (
            <Cell key={entry.range} fill={RISK_COLORS[entry.range]} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
})

const ChannelChart = memo(function ChannelChart({ data }) {
  if (data.length === 0) return (
    <div className="text-xs text-center py-6" style={{ color: 'var(--aegis-muted)' }}>
      No channel data — MAB scheduler not active
    </div>
  )
  return (
    <ResponsiveContainer width="100%" height={100}>
      <BarChart data={data}>
        <CartesianGrid strokeDasharray="3 3" stroke="var(--aegis-border)" vertical={false} />
        <XAxis dataKey="channel" tick={axisTickStyle} />
        <YAxis tick={axisTickStyle} width={25} allowDecimals={false} />
        <Tooltip contentStyle={tooltipStyle}
                 formatter={(value, name) => [value, name === 'devices' ? 'Devices' : 'Alerts']} />
        <Legend wrapperStyle={{ fontSize: 9, paddingTop: 4 }} />
        <Bar dataKey="devices" name="Devices" fill="var(--aegis-accent)" radius={[2, 2, 0, 0]} />
        <Bar dataKey="alerts" name="Alerts" fill="var(--aegis-danger, #ef4444)" radius={[2, 2, 0, 0]} />
      </BarChart>
    </ResponsiveContainer>
  )
})

const DetectionChart = memo(function DetectionChart({ data }) {
  if (data.length === 0) return (
    <div className="text-xs text-center py-6" style={{ color: 'var(--aegis-muted)' }}>No alerts in this timeframe</div>
  )
  return (
    <ResponsiveContainer width="100%" height={Math.max(80, data.length * 22 + 20)}>
      <BarChart data={data} layout="vertical" margin={{ left: 10 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="var(--aegis-border)" horizontal={false} />
        <XAxis type="number" tick={axisTickStyle} allowDecimals={false} />
        <YAxis type="category" dataKey="type" tick={axisTickStyle} width={110} />
        <Tooltip contentStyle={tooltipStyle}
                 formatter={(value) => [`${value} alert${value !== 1 ? 's' : ''}`, 'Count']} />
        <Bar dataKey="count" radius={[0, 3, 3, 0]}>
          {data.map((entry) => (
            <Cell key={entry.rawType} fill={SEVERITY_COLORS[entry.severity] || 'var(--aegis-accent)'} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
})

export const AnalyticsCharts = memo(function AnalyticsCharts() {
  const signals = useEventStore(s => s.signals)
  const alerts = useEventStore(s => s.alerts)
  const channelStats = useEventStore(s => s.channelStats)
  const riskScores = useDeviceStore(s => s.riskScores)
  const selectDevice = useDeviceStore(s => s.selectDevice)

  const [signalTimeframe, setSignalTimeframe] = useState(300)
  const [alertTimeframe, setAlertTimeframe] = useState(900)

  // Signal + jitter data with timeframe filter
  const signalData = useMemo(() => {
    const now = Date.now() / 1000
    let filtered = signals
    if (signalTimeframe !== Infinity) {
      filtered = signals.filter(s => {
        const t = new Date(s.timestamp).getTime() / 1000
        return now - t < signalTimeframe
      })
    }
    return filtered.slice(0, 100).reverse().map(s => ({
      signal: s.signal_dbm,
      jitter: s.jitter_ms,
      time: String(s.timestamp).slice(11, 19),
    }))
  }, [signals, signalTimeframe])

  // Risk distribution with device names
  const riskDist = useMemo(() => {
    const buckets = {
      '0-19': { range: '0-19', count: 0, devices: [] },
      '20-39': { range: '20-39', count: 0, devices: [] },
      '40-59': { range: '40-59', count: 0, devices: [] },
      '60-79': { range: '60-79', count: 0, devices: [] },
      '80-100': { range: '80-100', count: 0, devices: [] },
    }
    riskScores.forEach(r => {
      const s = r.score ?? 0
      const key = s >= 80 ? '80-100' : s >= 60 ? '60-79' : s >= 40 ? '40-59' : s >= 20 ? '20-39' : '0-19'
      buckets[key].count++
      buckets[key].devices.push({ bssid: r.bssid, vendor: r.vendor || '', score: s })
    })
    return Object.values(buckets)
  }, [riskScores])

  // Channel utilization chart data
  const channelData = useMemo(() => {
    if (!channelStats || typeof channelStats !== 'object') return []
    return Object.entries(channelStats)
      .map(([ch, stats]) => ({
        channel: `Ch ${ch}`,
        channelNum: parseInt(ch),
        devices: stats.new_device_count || 0,
        alerts: stats.alert_count || 0,
        pulls: stats.total_pulls || 0,
        reward: stats.avg_reward || 0,
      }))
      .sort((a, b) => a.channelNum - b.channelNum)
  }, [channelStats])

  // Detection timeline — alerts over time buckets
  const detectionTimeline = useMemo(() => {
    const now = Date.now() / 1000
    let filtered = alerts
    if (alertTimeframe !== Infinity) {
      filtered = alerts.filter(a => {
        const t = new Date(a.timestamp).getTime() / 1000
        return now - t < alertTimeframe
      })
    }
    // Group by anomaly_type with counts
    const typeMap = {}
    filtered.forEach(a => {
      const t = a.anomaly_type || 'unknown'
      typeMap[t] = (typeMap[t] || 0) + 1
    })
    return Object.entries(typeMap)
      .map(([type, count]) => ({
        type: type.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()),
        rawType: type,
        count,
        severity: filtered.find(a => a.anomaly_type === type)?.severity || 'MEDIUM',
      }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10)
  }, [alerts, alertTimeframe])

  // Click on risk bar → select first device in that bucket
  const handleRiskClick = useCallback((data) => {
    if (data?.devices?.length > 0) {
      selectDevice(data.devices[0].bssid)
    }
  }, [selectDevice])

  return (
    <div className="px-3 py-3 space-y-4">

      {/* Signal Strength & Jitter */}
      <div>
        <div className="flex items-center justify-between mb-1.5">
          <SectionHeader title="Signal Strength & Jitter" subtitle="dBm / ms over time" />
          <TimeframeSelector value={signalTimeframe} onChange={setSignalTimeframe} />
        </div>
        <div className="rounded p-2" style={{ background: 'var(--aegis-bg)' }}>
          <SignalChart data={signalData} />
        </div>
      </div>

      {/* Risk Score Distribution */}
      <div>
        <SectionHeader title="Risk Score Distribution" subtitle="click bar to view device" />
        <div className="rounded p-2" style={{ background: 'var(--aegis-bg)' }}>
          <RiskChart data={riskDist} onBarClick={handleRiskClick} />
        </div>
      </div>

      {/* Channel Utilization */}
      <div>
        <SectionHeader title="Channel Activity" subtitle="devices & alerts per channel" />
        <div className="rounded p-2" style={{ background: 'var(--aegis-bg)' }}>
          <ChannelChart data={channelData} />
        </div>
      </div>

      {/* Detection Timeline */}
      <div>
        <div className="flex items-center justify-between mb-1.5">
          <SectionHeader title="Detection Types" subtitle="alert breakdown" />
          <TimeframeSelector value={alertTimeframe} onChange={setAlertTimeframe} />
        </div>
        <div className="rounded p-2" style={{ background: 'var(--aegis-bg)' }}>
          <DetectionChart data={detectionTimeline} />
        </div>
      </div>

    </div>
  )
})
