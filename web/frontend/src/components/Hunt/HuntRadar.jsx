const ZONE_COLORS = {
  very_close: 'var(--aegis-success)',
  close: 'var(--aegis-accent)',
  medium: 'var(--aegis-warning)',
  far: 'var(--aegis-risk-med-high, #ff6723)',
  very_far: 'var(--aegis-danger)',
}

const ZONE_RINGS = { very_close: 20, close: 40, medium: 60, far: 80, very_far: 95 }
const ZONE_LABELS = { very_close: 'VERY CLOSE', close: 'CLOSE', medium: 'MEDIUM', far: 'FAR', very_far: 'VERY FAR' }
const TREND_ARROWS = { warmer: '\u25B2', colder: '\u25BC', stable: '\u25CF' }
const TREND_COLORS = { warmer: 'var(--aegis-success)', colder: 'var(--aegis-danger)', stable: 'var(--aegis-warning)' }

/**
 * Radar SVG showing zone rings, bearing arrow, RSSI, trend, and zone label.
 */
export function HuntRadar({ telemetry, bearingDeg, bearingLock, lockActive }) {
  if (!telemetry) return null

  return (
    <div className="flex-1 flex flex-col items-center justify-center">
      <svg viewBox="0 0 300 300" className="w-full h-full" style={{ maxWidth: '500px', maxHeight: '500px' }}>
        {/* Background rings */}
        {[140, 112, 84, 56, 28].map(r => (
          <circle key={r} cx="150" cy="150" r={r} fill="none" stroke="var(--aegis-border)" strokeWidth="0.5" strokeDasharray="3,3" />
        ))}

        {/* Zone labels */}
        <text x="150" y="18" textAnchor="middle" fill="var(--aegis-muted)" fontSize="8">VERY FAR</text>
        <text x="150" y="44" textAnchor="middle" fill="var(--aegis-muted)" fontSize="8">FAR</text>
        <text x="150" y="72" textAnchor="middle" fill="var(--aegis-muted)" fontSize="8">MEDIUM</text>
        <text x="150" y="100" textAnchor="middle" fill="var(--aegis-muted)" fontSize="8">CLOSE</text>

        {/* Active zone pulse */}
        {telemetry.zone && (
          <circle cx="150" cy="150" r={(ZONE_RINGS[telemetry.zone] || 95) * 1.4}
                  fill={ZONE_COLORS[telemetry.zone]} fillOpacity="0.12"
                  stroke={ZONE_COLORS[telemetry.zone]} strokeWidth="2">
            <animate attributeName="r"
                     values={`${(ZONE_RINGS[telemetry.zone] || 95) * 1.4};${(ZONE_RINGS[telemetry.zone] || 95) * 1.4 + 8};${(ZONE_RINGS[telemetry.zone] || 95) * 1.4}`}
                     dur={telemetry.state === 'converging' ? '0.5s' : '2s'} repeatCount="indefinite" />
          </circle>
        )}

        {/* Arrow markers */}
        <defs>
          <marker id="hunt-arrow" markerWidth="10" markerHeight="7" refX="10" refY="3.5" orient="auto">
            <polygon points="0 0, 10 3.5, 0 7" fill="var(--aegis-accent)" />
          </marker>
          <marker id="lock-arrow" markerWidth="10" markerHeight="7" refX="10" refY="3.5" orient="auto">
            <polygon points="0 0, 10 3.5, 0 7" fill="var(--aegis-success)" />
          </marker>
        </defs>

        {/* Bearing arrow */}
        {bearingDeg != null && (
          <line x1="150" y1="150"
                x2={150 + 120 * Math.sin(bearingDeg * Math.PI / 180)}
                y2={150 - 120 * Math.cos(bearingDeg * Math.PI / 180)}
                stroke="var(--aegis-accent)" strokeWidth="2.5" markerEnd="url(#hunt-arrow)" />
        )}

        {/* Locked bearing arrow (green, dashed) */}
        {lockActive && bearingLock.bearing_deg != null && (
          <line x1="150" y1="150"
                x2={150 + 130 * Math.sin(bearingLock.bearing_deg * Math.PI / 180)}
                y2={150 - 130 * Math.cos(bearingLock.bearing_deg * Math.PI / 180)}
                stroke="var(--aegis-success)" strokeWidth="2" strokeDasharray="6,3"
                markerEnd="url(#lock-arrow)" opacity="0.8" />
        )}

        {/* Center dot */}
        <circle cx="150" cy="150" r="6" fill="var(--aegis-accent)" />
        <circle cx="150" cy="150" r="9" fill="none" stroke="var(--aegis-accent)" strokeWidth="1" opacity="0.4" />

        {/* RSSI readout */}
        <text x="150" y="180" textAnchor="middle" fill="var(--aegis-text)" fontSize="28" fontFamily="monospace" fontWeight="bold">
          {telemetry.filtered_rssi}
        </text>
        <text x="150" y="195" textAnchor="middle" fill="var(--aegis-muted)" fontSize="10">dBm</text>

        {/* Trend */}
        {telemetry.trend && (
          <text x="150" y="220" textAnchor="middle" fill={TREND_COLORS[telemetry.trend]} fontSize="16" fontWeight="bold">
            {TREND_ARROWS[telemetry.trend]} {telemetry.trend.toUpperCase()}
          </text>
        )}

        {/* Zone */}
        {telemetry.zone && (
          <text x="150" y="245" textAnchor="middle" fill={ZONE_COLORS[telemetry.zone]} fontSize="14" fontWeight="bold">
            {ZONE_LABELS[telemetry.zone]}
          </text>
        )}
      </svg>
    </div>
  )
}
