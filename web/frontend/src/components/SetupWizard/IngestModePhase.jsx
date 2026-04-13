import * as PS from '../panelStyles'

const IconLive = ({ active }) => (
  <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke={active ? 'var(--aegis-accent)' : 'var(--aegis-muted)'} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    <path d="M12 20v-4" />
    <path d="M12 12a2 2 0 1 0 0-4 2 2 0 0 0 0 4z" />
    <path d="M8.5 13.5 6 16" />
    <path d="M15.5 13.5 18 16" />
    <path d="M5.5 6.5C7.3 4.9 9.5 4 12 4s4.7.9 6.5 2.5" />
    <path d="M8 9.5c1.1-.9 2.5-1.5 4-1.5s2.9.6 4 1.5" />
  </svg>
)

const IconPcap = ({ active }) => (
  <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke={active ? 'var(--aegis-accent)' : 'var(--aegis-muted)'} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
    <polyline points="14 2 14 8 20 8" />
    <path d="M12 18v-6" />
    <path d="M9 15l3-3 3 3" />
  </svg>
)

export function IngestModePhase({ ingestMode, onSelectMode }) {
  const modes = [
    {
      id: 'live',
      title: 'Live Monitor Mode',
      Icon: IconLive,
      desc: 'Use a WiFi adapter in monitor mode to capture live traffic. Requires compatible hardware.',
      tags: ['Real-time detection', 'Hardware required', 'Full IDS capability'],
    },
    {
      id: 'pcap',
      title: 'PCAP File Upload',
      Icon: IconPcap,
      desc: 'Upload a .pcap capture file for offline analysis. No special hardware needed.',
      tags: ['Offline analysis', 'No hardware needed', 'Replay at any speed'],
    },
  ]

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ textAlign: 'center', padding: '4px 0' }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
          Choose Ingest Mode
        </h2>
        <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 420, margin: '0 auto' }}>
          How will Aegis-6 receive wireless traffic for analysis?
        </p>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {modes.map(m => {
          const active = ingestMode === m.id
          return (
            <div key={m.id}
                 onClick={() => onSelectMode(m.id)}
                 style={{
                   ...PS.card,
                   cursor: 'pointer',
                   padding: '16px 18px',
                   border: active
                     ? '2px solid var(--aegis-accent)'
                     : '1px solid var(--aegis-border)',
                   background: active
                     ? 'color-mix(in srgb, var(--aegis-accent) 8%, var(--aegis-bg2))'
                     : 'var(--aegis-bg2)',
                   transition: 'all 0.15s ease',
                 }}>
              <div style={{ display: 'flex', alignItems: 'flex-start', gap: 14 }}>
                <m.Icon active={active} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{
                    fontSize: 14, fontWeight: 700,
                    color: active ? 'var(--aegis-accent)' : 'var(--aegis-text)',
                    marginBottom: 4,
                  }}>
                    {m.title}
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--aegis-muted)', lineHeight: 1.5 }}>
                    {m.desc}
                  </div>
                  <div style={{ display: 'flex', gap: 6, marginTop: 8, flexWrap: 'wrap' }}>
                    {m.tags.map(t => (
                      <span key={t} style={{
                        fontSize: 9, padding: '2px 8px', borderRadius: 10,
                        background: 'var(--aegis-bg)', color: 'var(--aegis-muted)',
                        border: '1px solid var(--aegis-border)',
                      }}>{t}</span>
                    ))}
                  </div>
                </div>
                <div style={{
                  width: 20, height: 20, borderRadius: '50%', flexShrink: 0,
                  border: active ? '6px solid var(--aegis-accent)' : '2px solid var(--aegis-border)',
                  background: active ? 'var(--aegis-bg)' : 'transparent',
                  transition: 'all 0.15s ease', marginTop: 4,
                }} />
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
