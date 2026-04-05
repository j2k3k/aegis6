import { memo } from 'react'
import {
  LineChart, Line, BarChart, Bar, XAxis, YAxis, Tooltip,
  ResponsiveContainer, CartesianGrid, Legend, Cell,
} from 'recharts'
import { RISK_COLORS, SEVERITY_COLORS, axisTickStyle, tooltipStyle } from './AnalyticsConstants'
import { CustomRiskTooltip, CustomSignalTooltip } from './AnalyticsWidgets'

// Memoized chart wrappers — only re-render when their specific data changes
export const SignalChart = memo(function SignalChart({ data, height = 120 }) {
  if (data.length === 0) return (
    <div className="text-xs text-center py-6" style={{ color: 'var(--aegis-muted)' }}>No signal data yet</div>
  )
  return (
    <ResponsiveContainer width="100%" height={height} minWidth={0} minHeight={0}>
      <LineChart data={data}>
        <CartesianGrid strokeDasharray="3 3" stroke="var(--aegis-border)" />
        <XAxis dataKey="time" tick={axisTickStyle} interval="preserveStartEnd" />
        <YAxis yAxisId="left" tick={axisTickStyle} width={40}
               label={{ value: 'dBm', angle: -90, position: 'insideLeft', offset: 5,
                        style: { fontSize: 9, fill: 'var(--aegis-muted)' } }} />
        <YAxis yAxisId="right" orientation="right" tick={axisTickStyle} width={40}
               label={{ value: 'ms', angle: 90, position: 'insideRight', offset: 5,
                        style: { fontSize: 9, fill: 'var(--aegis-muted)' } }} />
        <Tooltip content={<CustomSignalTooltip />} />
        <Legend wrapperStyle={{ fontSize: 9, paddingTop: 4 }} />
        <Line yAxisId="left" type="monotone" dataKey="signal" name="Signal (dBm)"
              stroke="var(--aegis-accent)" strokeWidth={1.5} dot={false} />
        <Line yAxisId="right" type="monotone" dataKey="jitter" name="Jitter (ms)"
              stroke="var(--aegis-warning)" strokeWidth={1} dot={false} strokeDasharray="4 2" />
      </LineChart>
    </ResponsiveContainer>
  )
})

export const RiskChart = memo(function RiskChart({ data, onBarClick, height = 100 }) {
  if (data.every(d => d.count === 0)) return (
    <div className="text-xs text-center py-6" style={{ color: 'var(--aegis-muted)' }}>No risk data yet</div>
  )
  return (
    <ResponsiveContainer width="100%" height={height} minWidth={0} minHeight={0}>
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

export const ChannelChart = memo(function ChannelChart({ data, height = 100 }) {
  if (data.length === 0) return (
    <div className="text-xs text-center py-6" style={{ color: 'var(--aegis-muted)' }}>
      No channel data — MAB scheduler not active
    </div>
  )
  return (
    <ResponsiveContainer width="100%" height={height} minWidth={0} minHeight={0}>
      <BarChart data={data}>
        <CartesianGrid strokeDasharray="3 3" stroke="var(--aegis-border)" vertical={false} />
        <XAxis dataKey="channel" tick={axisTickStyle} />
        <YAxis tick={axisTickStyle} width={25} allowDecimals={false} />
        <Tooltip contentStyle={tooltipStyle}
                 formatter={(value, name) => [value, name === 'devices' ? 'Devices' : 'Alerts']} />
        <Legend wrapperStyle={{ fontSize: 9, paddingTop: 4 }} />
        <Bar dataKey="devices" name="Devices" fill="var(--aegis-accent)" radius={[2, 2, 0, 0]} />
        <Bar dataKey="alerts" name="Alerts" fill="var(--aegis-danger)" radius={[2, 2, 0, 0]} />
      </BarChart>
    </ResponsiveContainer>
  )
})

export const DetectionChart = memo(function DetectionChart({ data, height }) {
  if (data.length === 0) return (
    <div className="text-xs text-center py-6" style={{ color: 'var(--aegis-muted)' }}>No alerts in this timeframe</div>
  )
  const chartHeight = height || Math.max(80, data.length * 22 + 20)
  return (
    <ResponsiveContainer width="100%" height={chartHeight} minWidth={0} minHeight={0}>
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
