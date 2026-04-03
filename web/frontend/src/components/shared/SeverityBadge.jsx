import { SEVERITY_COLORS } from '../../utils/threatConstants'

/**
 * Reusable severity badge pill.
 * Renders a compact uppercase label with the matching severity color as background.
 *
 *   <SeverityBadge severity="HIGH" />          → orange "HIGH" pill
 *   <SeverityBadge severity="critical" />      → red "CRITICAL" pill
 *   <SeverityBadge severity="MEDIUM" size="sm" /> → smaller yellow "MEDIUM"
 * @param {{severity: string, size?: 'xs'|'sm', className?: string}} props - Component props.
 * @param {string} props.severity - Severity level (CRITICAL, HIGH, MEDIUM, LOW).
 * @param {'xs'|'sm'} [props.size='sm'] - Badge size.
 * @param {string} [props.className=''] - Additional CSS classes.
 * @returns {JSX.Element|null} Badge element or null if no severity.
 */
export function SeverityBadge({ severity, size = 'sm', className = '' }) {
  if (!severity) return null
  const bg = SEVERITY_COLORS[severity] || SEVERITY_COLORS[severity.toUpperCase()] || 'var(--aegis-muted)'
  const label = severity.toUpperCase()

  const sizeClass = size === 'xs'
    ? 'text-[9px] px-1 py-0'
    : 'text-[10px] px-1.5 py-0.5'

  return (
    <span
      className={`inline-block font-bold uppercase tracking-wide rounded ${sizeClass} ${className}`}
      style={{ background: bg, color: 'var(--aegis-on-color)' }}
    >
      {label}
    </span>
  )
}

/**
 * Map a numeric risk score (0-100) to a CSS color variable.
 * Single source of truth for the 6-tier risk color scale.
 * @param {number} score - Risk score (0-100).
 * @returns {string} CSS color variable.
 */
export function riskColor(score) {
  if (score >= 90) return 'var(--aegis-risk-critical)'
  if (score >= 70) return 'var(--aegis-risk-high)'
  if (score >= 50) return 'var(--aegis-risk-med-high)'
  if (score >= 30) return 'var(--aegis-risk-med)'
  if (score >= 15) return 'var(--aegis-risk-med-low)'
  return 'var(--aegis-risk-low)'
}

/**
 * Map a severity string (CRITICAL/HIGH/MEDIUM/LOW) to a CSS color.
 * Uses SEVERITY_COLORS from threatConstants.
 * @param {string} severity - Severity level.
 * @returns {string} CSS color variable.
 */
export function severityColor(severity) {
  return SEVERITY_COLORS[severity] || SEVERITY_COLORS[severity?.toUpperCase()] || 'var(--aegis-muted)'
}
