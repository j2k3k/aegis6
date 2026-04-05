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
 * Lost state: fades radar, shows dashes for RSSI, pulses "Signal Lost" badge.
 */
export function HuntRadar({ telemetry, bearingDeg, bearingLock, lockActive }) {
  if (!telemetry) return null

  const isLost = telemetry.state === 'lost'
  const activeZone = telemetry.zone

  return (
    <div className="flex-1 flex flex-col items-center justify-center">
      <svg viewBox="0 0 300 300" className="w-full h-full"
           style={{ maxWidth: '500px', maxHeight: '500px', opacity: isLost ? 0.35 : 1, transition: 'opacity 0.5s' }}
           role="img" aria-label={`Hunt radar: ${isLost ? 'signal lost' : `${telemetry.filtered_rssi} dBm, zone ${activeZone}`}`}>
        {/* Background rings */}
        {[140, 112, 84, 56, 28].map(r => (
          <circle key={r} cx="150" cy="150" r={r} fill="none" stroke="var(--aegis-border)" strokeWidth="0.5" strokeDasharray="3,3" />
        ))}

        {/* Zone labels — active zone is bold/bright, others dimmed */}
        {[
          { key: 'very_far', y: 18 },
          { key: 'far', y: 44 },
          { key: 'medium', y: 72 },
          { key: 'close', y: 100 },
        ].map(({ key, y }) => (
          <text key={key} x="150" y={y} textAnchor="middle"
                fill={activeZone === key ? ZONE_COLORS[key] : 'var(--aegis-muted)'}
                fontSize={activeZone === key ? '9' : '8'}
                fontWeight={activeZone === key ? 'bold' : 'normal'}
                opacity={activeZone === key ? 1 : 0.5}>
            {ZONE_LABELS[key]}
          </text>
        ))}

        {/* Active zone pulse */}
        {telemetry.zone && !isLost && (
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

        {/* RSSI readout — show dashes when lost */}
        <text x="150" y="180" textAnchor="middle" fill="var(--aegis-text)" fontSize="28" fontFamily="monospace" fontWeight="bold">
          {isLost ? '— —' : telemetry.filtered_rssi}
        </text>
        <text x="150" y="195" textAnchor="middle" fill="var(--aegis-muted)" fontSize="10">
          {isLost ? 'no signal' : 'dBm'}
        </text>

        {/* Trend */}
        {telemetry.trend && !isLost && (
          <text x="150" y="220" textAnchor="middle" fill={TREND_COLORS[telemetry.trend]} fontSize="16" fontWeight="bold">
            {TREND_ARROWS[telemetry.trend]} {telemetry.trend.toUpperCase()}
          </text>
        )}

        {/* Zone */}
        {telemetry.zone && !isLost && (
          <text x="150" y="245" textAnchor="middle" fill={ZONE_COLORS[telemetry.zone]} fontSize="14" fontWeight="bold">
            {ZONE_LABELS[telemetry.zone]}
          </text>
        )}
      </svg>

      {/* Signal Lost overlay — below radar */}
      {isLost && (
        <div className="text-center mt-2" style={{ animation: 'pulse 1.5s infinite' }}>
          <span className="px-3 py-1 rounded text-xs font-bold"
                style={{ background: 'var(--aegis-danger)', color: 'var(--aegis-on-color)' }}>
            SIGNAL LOST
          </span>
          <div className="text-[10px] mt-1.5" style={{ color: 'var(--aegis-muted)' }}>
            Move to last known position or try a different channel
          </div>
        </div>
      )}
    </div>
  )
}
