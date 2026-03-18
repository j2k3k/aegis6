import { useMemo } from 'react'
import { useEventStore } from '../../stores/eventStore'
import { useDeviceStore } from '../../stores/deviceStore'
import {
  LineChart, Line, BarChart, Bar, XAxis, YAxis, Tooltip,
  ResponsiveContainer, CartesianGrid,
} from 'recharts'

export function AnalyticsCharts() {
  const signals = useEventStore(s => s.signals)
  const riskScores = useDeviceStore(s => s.riskScores)

  // Signal + jitter data
  const signalData = useMemo(() => {
    return signals.slice(0, 100).reverse().map((s, i) => ({
      i,
      signal: s.signal_dbm,
      jitter: s.jitter_ms,
      time: String(s.timestamp).slice(11, 19),
    }))
  }, [signals])

  // Risk distribution
  const riskDist = useMemo(() => {
    const buckets = { '0-19': 0, '20-39': 0, '40-59': 0, '60-79': 0, '80-100': 0 }
    riskScores.forEach(r => {
      const s = r.score ?? 0
      if (s >= 80) buckets['80-100']++
      else if (s >= 60) buckets['60-79']++
      else if (s >= 40) buckets['40-59']++
      else if (s >= 20) buckets['20-39']++
      else buckets['0-19']++
    })
    return Object.entries(buckets).map(([range, count]) => ({ range, count }))
  }, [riskScores])

  const chartStyle = {
    background: 'var(--aegis-bg)',
    border: '1px solid var(--aegis-border)',
    borderRadius: '4px',
    fontSize: '10px',
  }

  return (
    <div className="px-3 py-3 space-y-3">
      {/* Signal + Jitter chart */}
      <div>
        <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>
          Signal Strength & Jitter
        </div>
        <div className="rounded p-2" style={{ background: 'var(--aegis-bg)' }}>
          {signalData.length > 0 ? (
            <ResponsiveContainer width="100%" height={100}>
              <LineChart data={signalData}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--aegis-border)" />
                <XAxis dataKey="time" tick={{ fontSize: 9, fill: 'var(--aegis-muted)' }} interval="preserveStartEnd" />
                <YAxis tick={{ fontSize: 9, fill: 'var(--aegis-muted)' }} width={35} />
                <Tooltip contentStyle={chartStyle} />
                <Line type="monotone" dataKey="signal" stroke="var(--aegis-accent)" strokeWidth={1.5} dot={false} />
                <Line type="monotone" dataKey="jitter" stroke="var(--aegis-warning)" strokeWidth={1} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          ) : (
            <div className="text-xs text-center py-4" style={{ color: 'var(--aegis-muted)' }}>
              No signal data
            </div>
          )}
        </div>
      </div>

      {/* Risk distribution */}
      <div>
        <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>
          Risk Score Distribution
        </div>
        <div className="rounded p-2" style={{ background: 'var(--aegis-bg)' }}>
          {riskScores.length > 0 ? (
            <ResponsiveContainer width="100%" height={80}>
              <BarChart data={riskDist}>
                <XAxis dataKey="range" tick={{ fontSize: 9, fill: 'var(--aegis-muted)' }} />
                <YAxis tick={{ fontSize: 9, fill: 'var(--aegis-muted)' }} width={25} />
                <Tooltip contentStyle={chartStyle} />
                <Bar dataKey="count" fill="var(--aegis-accent)" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div className="text-xs text-center py-4" style={{ color: 'var(--aegis-muted)' }}>
              No risk data
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
