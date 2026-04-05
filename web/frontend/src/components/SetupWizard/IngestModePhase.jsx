import * as PS from '../panelStyles'

export function IngestModePhase({ ingestMode, onSelectMode }) {
  const modes = [
    {
      id: 'live',
      title: 'Live Monitor Mode',
      icon: '📡',
      desc: 'Use a WiFi adapter in monitor mode to capture live traffic. Requires compatible hardware.',
      tags: ['Real-time detection', 'Hardware required', 'Full IDS capability'],
    },
    {
      id: 'pcap',
      title: 'PCAP File Upload',
      icon: '📁',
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
                <span style={{ fontSize: 28, lineHeight: 1 }}>{m.icon}</span>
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
