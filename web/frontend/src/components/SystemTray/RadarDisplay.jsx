const TREND_ARROWS = { warmer: '▲', colder: '▼', stable: '●' }
const TREND_COLORS = { warmer: 'var(--aegis-success)', colder: 'var(--aegis-danger)', stable: 'var(--aegis-warning)' }
const ZONE_LABELS = { very_close: 'VERY CLOSE', close: 'CLOSE', medium: 'MEDIUM', far: 'FAR', very_far: 'VERY FAR' }
const ZONE_COLORS = { very_close: 'var(--aegis-success)', close: '#22d3ee', medium: 'var(--aegis-warning)', far: '#f97316', very_far: 'var(--aegis-danger)' }
const ZONE_RINGS = { very_close: 20, close: 40, medium: 60, far: 80, very_far: 95 }

export function RadarDisplay({
  telemetry,
  bearingDeg,
  compassData,
  startBearingScan,
  feedBearingSample,
  stopBearingScan,
  bearingAngle,
  rssiHistory,
}) {
  const rssiPercent = telemetry ? Math.max(0, Math.min(100, ((telemetry.filtered_rssi + 100) / 80) * 100)) : 0

  return (
    <>
      {/* Main display: Radar + Compass side by side — fills available height */}
      <div className="flex gap-3 mb-2 flex-1 min-h-0">
        {/* Radar proximity display */}
        <div className="flex-1 flex items-center justify-center" style={{ minWidth: '140px' }}>
          <svg viewBox="0 0 200 200" className="w-full h-full" style={{ maxWidth: '400px' }}>
            {/* Background rings */}
            {[95, 80, 60, 40, 20].map((r, i) => (
              <circle key={r} cx="100" cy="100" r={r} fill="none" stroke="var(--aegis-border)" strokeWidth="0.5" strokeDasharray="2,2" />
            ))}
            {/* Zone labels */}
            <text x="100" y="12" textAnchor="middle" fill="var(--aegis-muted)" fontSize="6">VERY FAR</text>
            <text x="100" y="28" textAnchor="middle" fill="var(--aegis-muted)" fontSize="6">FAR</text>
            <text x="100" y="48" textAnchor="middle" fill="var(--aegis-muted)" fontSize="6">MEDIUM</text>
            <text x="100" y="68" textAnchor="middle" fill="var(--aegis-muted)" fontSize="6">CLOSE</text>

            {/* Active zone highlight pulse */}
            <circle cx="100" cy="100" r={ZONE_RINGS[telemetry.zone] || 95}
                    fill={ZONE_COLORS[telemetry.zone]} fillOpacity="0.15"
                    stroke={ZONE_COLORS[telemetry.zone]} strokeWidth="2">
              <animate attributeName="r" values={`${ZONE_RINGS[telemetry.zone]};${ZONE_RINGS[telemetry.zone] + 5};${ZONE_RINGS[telemetry.zone]}`}
                       dur={telemetry.state === 'converging' ? '0.5s' : '2s'} repeatCount="indefinite" />
              <animate attributeName="fillOpacity" values="0.15;0.05;0.15" dur="2s" repeatCount="indefinite" />
            </circle>

            {/* Bearing arrow (if we have one) */}
            {bearingDeg != null && (
              <line x1="100" y1="100"
                    x2={100 + 85 * Math.sin(bearingDeg * Math.PI / 180)}
                    y2={100 - 85 * Math.cos(bearingDeg * Math.PI / 180)}
                    stroke="var(--aegis-accent)" strokeWidth="2" markerEnd="url(#arrowhead)" />
            )}
            <defs>
              <marker id="arrowhead" markerWidth="8" markerHeight="6" refX="8" refY="3" orient="auto">
                <polygon points="0 0, 8 3, 0 6" fill="var(--aegis-accent)" />
              </marker>
            </defs>

            {/* Center dot (you are here) */}
            <circle cx="100" cy="100" r="4" fill="var(--aegis-accent)" />
            <circle cx="100" cy="100" r="6" fill="none" stroke="var(--aegis-accent)" strokeWidth="1" opacity="0.5" />

            {/* Big RSSI text in center */}
            <text x="100" y="125" textAnchor="middle" fill="var(--aegis-text)" fontSize="18" fontFamily="monospace" fontWeight="bold">
              {telemetry.filtered_rssi}
            </text>
            <text x="100" y="135" textAnchor="middle" fill="var(--aegis-muted)" fontSize="7">dBm</text>

            {/* Trend indicator */}
            <text x="100" y="155" textAnchor="middle" fill={TREND_COLORS[telemetry.trend]} fontSize="12" fontWeight="bold">
              {TREND_ARROWS[telemetry.trend]} {telemetry.trend.toUpperCase()}
            </text>

            {/* Zone label */}
            <text x="100" y="170" textAnchor="middle" fill={ZONE_COLORS[telemetry.zone]} fontSize="10" fontWeight="bold">
              {ZONE_LABELS[telemetry.zone]}
            </text>
          </svg>
        </div>

        {/* Right column: compass rose + sparkline */}
        <div className="flex-1 flex flex-col" style={{ minWidth: '140px' }}>
          {/* Compass rose (if bearing data exists) */}
          {compassData.length > 0 ? (
            <svg viewBox="0 0 160 160" className="w-full flex-1" style={{ maxWidth: '300px' }}>
              <circle cx="80" cy="80" r="70" fill="none" stroke="var(--aegis-border)" strokeWidth="0.5" />
              {['N','E','S','W'].map((d, i) => (
                <text key={d} x={80 + 65 * Math.sin(i * Math.PI / 2)} y={80 - 65 * Math.cos(i * Math.PI / 2) + 3}
                      textAnchor="middle" fill="var(--aegis-muted)" fontSize="8">{d}</text>
              ))}
              {/* Plot compass RSSI data as polar chart */}
              <polygon fill="var(--aegis-accent)" fillOpacity="0.2" stroke="var(--aegis-accent)" strokeWidth="1"
                       points={compassData.map(p => {
                         const r = Math.max(10, ((p.rssi + 100) / 80) * 60)
                         const rad = p.angle * Math.PI / 180
                         return `${80 + r * Math.sin(rad)},${80 - r * Math.cos(rad)}`
                       }).join(' ')} />
              {/* Bearing arrow */}
              {bearingDeg != null && (
                <>
                  <line x1="80" y1="80" x2={80 + 55 * Math.sin(bearingDeg * Math.PI / 180)}
                        y2={80 - 55 * Math.cos(bearingDeg * Math.PI / 180)}
                        stroke="var(--aegis-danger)" strokeWidth="2" />
                  <text x={80 + 60 * Math.sin(bearingDeg * Math.PI / 180)}
                        y={80 - 60 * Math.cos(bearingDeg * Math.PI / 180)}
                        textAnchor="middle" fill="var(--aegis-danger)" fontSize="8" fontWeight="bold">
                    {Math.round(bearingDeg)}°
                  </text>
                </>
              )}
            </svg>
          ) : (
            <div className="text-center py-3" style={{ color: 'var(--aegis-muted)' }}>
              <div className="text-[10px] mb-2">No bearing data yet</div>
              <button onClick={startBearingScan} className="px-3 py-1 rounded text-[10px] font-bold"
                      style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-accent)', color: 'var(--aegis-accent)' }}>
                Start Bearing Scan
              </button>
            </div>
          )}

          {/* Bearing scan controls (if scanning) */}
          {telemetry.bearing?.scanning && (
            <div className="flex items-center gap-1 mt-1">
              <span className="text-[10px]" style={{ color: 'var(--aegis-warning)' }}>
                Scanning... rotate to {bearingAngle}°
              </span>
              <button onClick={feedBearingSample} className="px-2 py-0.5 rounded text-[10px]"
                      style={{ background: 'var(--aegis-accent)', color: '#fff' }}>Mark {bearingAngle}°</button>
              <button onClick={stopBearingScan} className="px-2 py-0.5 rounded text-[10px]"
                      style={{ background: 'var(--aegis-warning)', color: '#fff' }}>Done</button>
            </div>
          )}

          {/* Sparkline */}
          {rssiHistory.length > 1 && (
            <div style={{ height: '35px' }} className="mt-1">
              <svg width="100%" height="35" viewBox={`0 0 ${rssiHistory.length - 1} 35`} preserveAspectRatio="none">
                <polyline fill="none" stroke="var(--aegis-accent)" strokeWidth="1.5"
                  points={rssiHistory.map((v, i) => {
                    const y = 35 - ((v + 100) / 80) * 35
                    return `${i},${Math.max(0, Math.min(35, y))}`
                  }).join(' ')} />
              </svg>
            </div>
          )}
        </div>
      </div>

      {/* RSSI bar */}
      <div className="mb-1 rounded overflow-hidden" style={{ background: 'var(--aegis-bg)', height: '12px' }}>
        <div style={{
          width: `${rssiPercent}%`, height: '100%',
          background: 'linear-gradient(90deg, var(--aegis-danger), var(--aegis-warning), var(--aegis-success))',
          transition: 'width 0.3s ease',
        }} />
      </div>
    </>
  )
}
