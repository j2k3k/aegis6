// Note: These use hardcoded hex values because Recharts renders to SVG which cannot resolve CSS variables.
// If theme colors change, update these values to match the corresponding --aegis-* variables.
export const RISK_COLORS = {
  '0-19': '#22c55e', // matches --aegis-success
  '20-39': '#84cc16',
  '40-59': '#f59e0b', // matches --aegis-warning
  '60-79': '#f97316',
  '80-100': '#ef4444', // matches --aegis-danger
}

// Note: These use hardcoded hex values because Recharts renders to SVG which cannot resolve CSS variables.
// If theme colors change, update these values to match the corresponding --aegis-* variables.
export const SEVERITY_COLORS = {
  CRITICAL: '#ef4444', // matches --aegis-danger
  HIGH: '#f97316',
  MEDIUM: '#f59e0b', // matches --aegis-warning
  LOW: '#22c55e', // matches --aegis-success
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
