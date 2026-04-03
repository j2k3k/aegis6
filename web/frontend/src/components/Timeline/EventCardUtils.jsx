export const TYPE_STYLES = {
  alert: { border: 'var(--aegis-danger)', icon: '▲', badge: 'ALERT' },
  rule: { border: 'var(--aegis-warning)', icon: '◎', badge: 'RULE' },
  ai: { border: 'var(--aegis-purple)', icon: '◆', badge: 'AI' },
  note: { border: 'var(--aegis-success)', icon: '●', badge: 'NOTE' },
  p2p: { border: 'var(--aegis-muted)', icon: '⇌', badge: 'P2P' },
  whitelist_prompt: { border: 'var(--aegis-accent)', icon: '?', badge: 'INFRA' },
}

// Re-export from single source of truth
export { SEVERITY_COLORS } from '../../utils/threatConstants'

// Re-export from single source of truth
export { formatAbsoluteTime as formatTime, formatRelativeTime } from '../../utils/formatTime'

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
