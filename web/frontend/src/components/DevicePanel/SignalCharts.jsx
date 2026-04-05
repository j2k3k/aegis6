/**
 * Signal and Beacon Jitter sparkline charts for DeviceDetail.
 */
import { AreaChart, Area, BarChart, Bar, ResponsiveContainer, Tooltip } from 'recharts'

const chartTooltipStyle = {
  background: 'var(--aegis-bg2)',
  border: '1px solid var(--aegis-border)',
  fontSize: '10px',
}

export function SignalSparkline({ signalHistory, height = 80 }) {
  const data = (signalHistory || []).map((v, i) => ({ i, signal: v }))
  if (data.length === 0) return null

  return (
    <div className="mb-3">
      <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>
        Signal History
      </div>
      <ResponsiveContainer width="100%" height={height} minWidth={0} minHeight={0}>
        <AreaChart data={data}>
          <defs>
            <linearGradient id="signalGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="var(--aegis-accent)" stopOpacity={0.3}/>
              <stop offset="95%" stopColor="var(--aegis-accent)" stopOpacity={0}/>
            </linearGradient>
          </defs>
          <Tooltip contentStyle={chartTooltipStyle}
                   formatter={(v) => [`${v} dBm`, 'Signal']} />
          <Area type="monotone" dataKey="signal" stroke="var(--aegis-accent)" fill="url(#signalGrad)" />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

export function JitterSparkline({ jitter }) {
  if (!jitter || !jitter.intervals_ms?.length) return null

  const data = jitter.intervals_ms.map((v, i) => ({ i, ms: v }))

  return (
    <div className="mb-3">
      <div className="flex items-center gap-2 mb-1">
        <span className="text-[10px] font-medium" style={{ color: 'var(--aegis-muted)' }}>
          Beacon Jitter
        </span>
        <span className="text-[9px] px-1 py-0.5 rounded" style={{
          background: jitter.is_software_ap ? 'var(--aegis-danger)' : 'var(--aegis-success)',
          color: 'var(--aegis-on-color)',
        }}>
          {jitter.is_software_ap ? 'SOFTWARE AP' : 'HARDWARE AP'}
        </span>
        <span className="text-[9px] ml-auto" style={{ color: 'var(--aegis-muted)' }}>
          σ={jitter.std_dev_ms}ms · μ={jitter.mean_interval_ms}ms
        </span>
      </div>
      <ResponsiveContainer width="100%" height={40} minWidth={0} minHeight={0}>
        <BarChart data={data}>
          <Tooltip contentStyle={chartTooltipStyle}
                   formatter={(v) => [`${v} ms`, 'Interval']} />
          <Bar dataKey="ms" fill={jitter.is_software_ap ? 'var(--aegis-danger)' : 'var(--aegis-accent)'} radius={[1,1,0,0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}
