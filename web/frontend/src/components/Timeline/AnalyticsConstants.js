// Note: These use hardcoded hex values because Recharts renders to SVG which cannot resolve CSS variables.
// If theme colors change, update these values to match the corresponding --aegis-* variables.
export const RISK_COLORS = {
  '0-19': '#30d158', // matches --aegis-success (Apple green)
  '20-39': '#a8d158', // matches --aegis-risk-med-low
  '40-59': '#ff9f0a', // matches --aegis-warning (Apple orange)
  '60-79': '#ff6723', // matches --aegis-risk-med-high
  '80-100': '#ff3b30', // matches --aegis-danger (Apple red)
}

// Note: These use hardcoded hex values because Recharts renders to SVG which cannot resolve CSS variables.
// If theme colors change, update these values to match the corresponding --aegis-* variables.
export const SEVERITY_COLORS = {
  CRITICAL: '#ff3b30', // matches --aegis-danger (Apple red)
  HIGH: '#ff6723',     // matches --aegis-risk-med-high
  MEDIUM: '#ff9f0a',   // matches --aegis-warning (Apple orange)
  LOW: '#30d158',      // matches --aegis-success (Apple green)
}

export const TIMEFRAMES = [
  { label: '5m', seconds: 300 },
  { label: '15m', seconds: 900 },
  { label: '1h', seconds: 3600 },
  { label: 'All', seconds: Infinity },
]

export const tooltipStyle = {
  background: 'var(--aegis-bg2)',
  border: '1px solid var(--aegis-border)',
  borderRadius: '4px',
  fontSize: '10px',
  color: 'var(--aegis-text)',
}

export const axisTickStyle = { fontSize: 9, fill: 'var(--aegis-muted)' }
