export const TYPE_STYLES = {
  alert: { border: 'var(--aegis-danger)', icon: '▲', badge: 'ALERT' },
  rule: { border: 'var(--aegis-warning)', icon: '◎', badge: 'RULE' },
  ai: { border: 'var(--aegis-purple)', icon: '◆', badge: 'AI' },
  note: { border: 'var(--aegis-success)', icon: '●', badge: 'NOTE' },
  p2p: { border: 'var(--aegis-muted)', icon: '⇌', badge: 'P2P' },
  whitelist_prompt: { border: 'var(--aegis-accent)', icon: '?', badge: 'INFRA' },
}

export const SEVERITY_COLORS = {
  CRITICAL: 'var(--aegis-danger)',
  HIGH: 'var(--aegis-risk-med-high)',
  MEDIUM: 'var(--aegis-warning)',
  LOW: 'var(--aegis-muted)',
  INFO: 'var(--aegis-accent)',
}

export function formatTime(ts) {
  if (!ts) return ''
  try {
    const d = new Date(ts)
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  } catch {
    return String(ts).slice(11, 19)
  }
}

export function formatRelativeTime(ts) {
  if (!ts) return ''
  try {
    const now = Date.now()
    const d = new Date(ts).getTime()
    const diffSec = Math.floor((now - d) / 1000)
    if (diffSec < 5) return 'just now'
    if (diffSec < 60) return `${diffSec}s ago`
    const diffMin = Math.floor(diffSec / 60)
    if (diffMin < 60) return `${diffMin}m ago`
    const diffHr = Math.floor(diffMin / 60)
    if (diffHr < 24) return `${diffHr}h ago`
    const diffDay = Math.floor(diffHr / 24)
    return `${diffDay}d ago`
  } catch {
    return ''
  }
}

export function MacLabel({ mac, vendor, onClick }) {
  if (!mac) return null
  const v = vendor && vendor !== 'Unknown' ? vendor : null
  return (
    <span className="font-mono text-[10px] cursor-pointer hover:underline"
          style={{ color: 'var(--aegis-accent)' }}
          onClick={() => onClick(mac)}>
      {mac}{v && <span style={{ color: 'var(--aegis-muted)', fontFamily: 'inherit' }}> ({v})</span>}
    </span>
  )
}
