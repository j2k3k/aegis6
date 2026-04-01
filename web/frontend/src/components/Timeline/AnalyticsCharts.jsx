import { memo, useMemo, useState, useCallback } from 'react'
import { useEventStore } from '../../stores/eventStore'
import { useDeviceStore } from '../../stores/deviceStore'
import {
  SectionHeader,
  TimeframeSelector,
} from './AnalyticsWidgets'
import {
  SignalChart,
  RiskChart,
  ChannelChart,
  DetectionChart,
} from './AnalyticsSubcharts'

export const AnalyticsCharts = memo(function AnalyticsCharts() {
  const signals = useEventStore(s => s.signals)
  const alerts = useEventStore(s => s.alerts)
  const channelStats = useEventStore(s => s.channelStats)
  const riskScores = useDeviceStore(s => s.riskScores)
  const selectDevice = useDeviceStore(s => s.selectDevice)

  const [signalTimeframe, setSignalTimeframe] = useState(300)
  const [alertTimeframe, setAlertTimeframe] = useState(900)

  // Signal + jitter data with timeframe filter
  // Auto-expands to "All" if selected window is empty but data exists
  const signalData = useMemo(() => {
    const now = Date.now() / 1000
    const toChart = (list) => list.slice(0, 100).reverse().map(s => ({
      signal: s.signal_dbm,
      jitter: s.jitter_ms,
      time: String(s.timestamp).slice(11, 19),
    }))
    if (signalTimeframe === Infinity) return toChart(signals)
    const filtered = signals.filter(s => {
      const t = new Date(s.timestamp).getTime() / 1000
      return !isNaN(t) && now - t < signalTimeframe
    })
    // If nothing in window but raw data exists, show all available
    if (filtered.length === 0 && signals.length > 0) return toChart(signals)
    return toChart(filtered)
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
    // Sprint 2: SSE now sends { mab: {...}, channels: [...], ... }
    // Fall back to flat format for backwards compat
    const mab = channelStats.mab || channelStats
    if (!mab || typeof mab !== 'object') return []
    return Object.entries(mab)
      .filter(([k]) => !['channels', 'band_summary', 'unexpected_channels', 'dfs_events', 'congestion_heatmap', 'total_channels_active'].includes(k))
      .map(([ch, stats]) => ({
        channel: `Ch ${ch}`,
        channelNum: parseInt(ch),
        devices: stats.new_device_count || 0,
        alerts: stats.alert_count || 0,
        pulls: stats.total_pulls || 0,
        reward: stats.avg_reward || 0,
      }))
      .filter(d => !isNaN(d.channelNum))
      .sort((a, b) => a.channelNum - b.channelNum)
  }, [channelStats])

  // Detection timeline — alerts over time buckets
  const detectionTimeline = useMemo(() => {
    const now = Date.now() / 1000
    let filtered = alerts
    if (alertTimeframe !== Infinity) {
      filtered = alerts.filter(a => {
        const t = new Date(a.timestamp).getTime() / 1000
        return !isNaN(t) && now - t < alertTimeframe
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
