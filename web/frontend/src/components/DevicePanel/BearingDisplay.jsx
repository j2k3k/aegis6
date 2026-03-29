/**
 * BearingDisplay — Compass rose + bearing indicator for direction finding.
 * Sprint 3: Shows estimated bearing to device with confidence ring.
 *
 * Props:
 *   bearing_deg: 0-360 (null if no data)
 *   bearing_confidence: 0.0-1.0
 *   bearing_method: "omni" | "directional" | "peak_gain" | "body_shielding" | "multi_scan"
 *   bearing_timestamp: epoch seconds
 *   signal_dbm: current RSSI (for distance arc)
 */

const SIZE = 120
const CX = SIZE / 2
const CY = SIZE / 2
const R = 48  // compass outer radius

const CARDINAL = [
  { label: 'N', angle: 0 },
  { label: 'E', angle: 90 },
  { label: 'S', angle: 180 },
  { label: 'W', angle: 270 },
]

export function BearingDisplay({ bearing_deg, bearing_confidence, bearing_method, bearing_timestamp, signal_dbm }) {
  if (bearing_deg == null) return null

  const conf = bearing_confidence || 0
  const age = bearing_timestamp ? Math.round((Date.now() / 1000) - bearing_timestamp) : null
  const ageStr = age != null
    ? age < 60 ? `${age}s ago`
    : age < 3600 ? `${Math.round(age / 60)}m ago`
    : `${Math.round(age / 3600)}h ago`
    : ''

  // Confidence arc: full circle at 0 confidence, narrow wedge at high confidence
  const uncertaintyDeg = Math.max(5, (1 - conf) * 60)  // ±5° to ±60°

  return (
    <div style={{ marginBottom: 12 }}>
      <div style={{ fontSize: 10, fontWeight: 600, color: 'var(--aegis-muted)', marginBottom: 4 }}>Direction Finding</div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
        {/* Compass Rose SVG */}
        <svg width={SIZE} height={SIZE} viewBox={`0 0 ${SIZE} ${SIZE}`}>
          {/* Background circle */}
          <circle cx={CX} cy={CY} r={R} fill="var(--aegis-bg)" stroke="var(--aegis-border)" strokeWidth={1} />

          {/* Degree ticks */}
          {Array.from({ length: 36 }, (_, i) => {
            const deg = i * 10
            const rad = (deg - 90) * Math.PI / 180
            const r1 = R - (deg % 30 === 0 ? 8 : 4)
            const r2 = R
            return (
              <line key={i}
                x1={CX + r1 * Math.cos(rad)} y1={CY + r1 * Math.sin(rad)}
                x2={CX + r2 * Math.cos(rad)} y2={CY + r2 * Math.sin(rad)}
                stroke="var(--aegis-border)" strokeWidth={deg % 30 === 0 ? 1.5 : 0.5} />
            )
          })}

          {/* Cardinal labels */}
          {CARDINAL.map(c => {
            const rad = (c.angle - 90) * Math.PI / 180
            const lr = R + 8
            return (
              <text key={c.label} x={CX + lr * Math.cos(rad)} y={CY + lr * Math.sin(rad)}
                fill={c.label === 'N' ? 'var(--aegis-danger)' : 'var(--aegis-muted)'}
                fontSize={8} fontWeight={700} textAnchor="middle" dominantBaseline="central">
                {c.label}
              </text>
            )
          })}

          {/* Confidence wedge (uncertainty cone) */}
          <UncertaintyWedge cx={CX} cy={CY} r={R - 2} bearing={bearing_deg} spread={uncertaintyDeg} />

          {/* Bearing arrow */}
          <BearingArrow cx={CX} cy={CY} r={R - 4} bearing={bearing_deg} confidence={conf} />

          {/* Center dot */}
          <circle cx={CX} cy={CY} r={3} fill="var(--aegis-accent)" />

          {/* Bearing degree readout */}
          <text x={CX} y={CY + R + 18} fill="var(--aegis-text)" fontSize={10} fontWeight={700} textAnchor="middle">
            {Math.round(bearing_deg)}°
          </text>
        </svg>

        {/* Info panel */}
        <div style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.6 }}>
          <div>
            <span style={{ color: 'var(--aegis-text)', fontWeight: 700, fontSize: 14 }}>{Math.round(bearing_deg)}°</span>
            <span style={{ marginLeft: 4 }}>{compassDirection(bearing_deg)}</span>
          </div>
          <div>Confidence: <span style={{ color: confColor(conf), fontWeight: 600 }}>{Math.round(conf * 100)}%</span></div>
          <div>Method: <span style={{ color: 'var(--aegis-text)' }}>{methodLabel(bearing_method)}</span></div>
          {ageStr && <div>Updated: <span style={{ color: 'var(--aegis-text)' }}>{ageStr}</span></div>}
          {signal_dbm && <div>Signal: <span style={{ color: 'var(--aegis-text)' }}>{signal_dbm} dBm</span></div>}
        </div>
      </div>
    </div>
  )
}

/* ── SVG sub-components ── */

function BearingArrow({ cx, cy, r, bearing, confidence }) {
  const rad = (bearing - 90) * Math.PI / 180
  const tipX = cx + (r - 2) * Math.cos(rad)
  const tipY = cy + (r - 2) * Math.sin(rad)
  const baseR = 8
  const leftRad = (bearing - 90 - 150) * Math.PI / 180
  const rightRad = (bearing - 90 + 150) * Math.PI / 180
  const lx = cx + baseR * Math.cos(leftRad)
  const ly = cy + baseR * Math.sin(leftRad)
  const rx = cx + baseR * Math.cos(rightRad)
  const ry = cy + baseR * Math.sin(rightRad)

  const color = confColor(confidence)

  return (
    <polygon
      points={`${tipX},${tipY} ${lx},${ly} ${cx},${cy} ${rx},${ry}`}
      fill={color} fillOpacity={0.8}
      stroke={color} strokeWidth={1} strokeLinejoin="round"
    />
  )
}

function UncertaintyWedge({ cx, cy, r, bearing, spread }) {
  const startAngle = bearing - spread
  const endAngle = bearing + spread
  const startRad = (startAngle - 90) * Math.PI / 180
  const endRad = (endAngle - 90) * Math.PI / 180
  const x1 = cx + r * Math.cos(startRad)
  const y1 = cy + r * Math.sin(startRad)
  const x2 = cx + r * Math.cos(endRad)
  const y2 = cy + r * Math.sin(endRad)
  const largeArc = spread * 2 > 180 ? 1 : 0

  return (
    <path
      d={`M ${cx} ${cy} L ${x1} ${y1} A ${r} ${r} 0 ${largeArc} 1 ${x2} ${y2} Z`}
      fill="var(--aegis-accent)" fillOpacity={0.1}
      stroke="var(--aegis-accent)" strokeWidth={0.5} strokeOpacity={0.3}
    />
  )
}

/* ── Helpers ── */

function confColor(c) {
  if (c >= 0.7) return 'var(--aegis-success)'
  if (c >= 0.4) return 'var(--aegis-warning)'
  return 'var(--aegis-danger)'
}

function compassDirection(deg) {
  const dirs = ['N', 'NNE', 'NE', 'ENE', 'E', 'ESE', 'SE', 'SSE', 'S', 'SSW', 'SW', 'WSW', 'W', 'WNW', 'NW', 'NNW']
  return dirs[Math.round(((deg % 360) / 22.5)) % 16]
}

function methodLabel(m) {
  const labels = {
    'omni': 'Omni (body shield)',
    'directional': 'Directional',
    'peak_gain': 'Peak gain',
    'body_shielding': 'Body shielding',
    'multi_scan': 'Multi-scan avg',
    'multi-sample': 'Multi-sample',
  }
  return labels[m] || m || 'Unknown'
}
