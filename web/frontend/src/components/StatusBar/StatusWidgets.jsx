import { MODES } from '../../stores/uiStore'

/** Morphing pill nav button — icon-only when inactive, expands into filled pill when active */
export function NavBtn({ label, active, onClick, children }) {
  return (
    <button
      onClick={onClick}
      className={`nav-pill${active ? ' nav-pill--active' : ''}`}>
      {children}
      <span className="nav-pill__label"><span>{label}</span></span>
    </button>
  )
}

export function ModeIcon({ mode }) {
  if (mode === MODES.DASHBOARD) {
    return (
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
           strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <rect x="3" y="3" width="7" height="7" /><rect x="14" y="3" width="7" height="7" />
        <rect x="3" y="14" width="7" height="7" /><rect x="14" y="14" width="7" height="7" />
      </svg>
    )
  }
  if (mode === MODES.HUNT) {
    return (
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
           strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z" />
        <circle cx="12" cy="12" r="3" />
      </svg>
    )
  }
  if (mode === MODES.INVESTIGATE) {
    return (
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
           strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <circle cx="11" cy="11" r="8" />
        <path d="M21 21l-4.35-4.35" />
      </svg>
    )
  }
  // Monitor
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
         strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M2 20h.01M7 20v-4M12 20v-8M17 20V8M22 4v16" />
    </svg>
  )
}

export function StatusDot({ active, label, warn, title: titleProp }) {
  const color = warn && active
    ? 'var(--aegis-warning)'
    : active ? 'var(--aegis-success)' : 'var(--aegis-border)'

  return (
    <span
      className="flex items-center gap-1"
      role="status"
      aria-label={`${label} ${active ? 'active' : 'inactive'}`}
      title={titleProp || `${label} ${active ? 'active' : 'inactive'}`}
      style={{ color: active ? 'var(--aegis-text)' : 'var(--aegis-muted)' }}
    >
      <span
        aria-hidden="true"
        style={{
          width: 10,
          height: 10,
          borderRadius: '50%',
          display: 'inline-block',
          verticalAlign: 'middle',
          background: color,
          opacity: active ? 1 : 0.6,
          animation: active ? 'statusPulse 2s ease-in-out infinite' : 'none',
        }}
      />
      <span style={{ fontWeight: active ? 600 : 400, letterSpacing: '0.02em' }}>{label}</span>
    </span>
  )
}
