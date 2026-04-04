import * as PS from '../panelStyles'

export function ScanIntroPhase({
  duration,
  onDurationChange,
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ textAlign: 'center', padding: '4px 0' }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
          Identify Your Infrastructure
        </h2>
        <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 420, margin: '0 auto' }}>
          Aegis-6 will listen for nearby access points, then let you choose
          which ones are <strong style={{ color: 'var(--aegis-text)' }}>yours</strong>.
          Nothing is authorized automatically.
        </p>
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 12 }}>
        {[
          { num: '1', title: 'Scan', desc: 'Listen to your WiFi environment' },
          { num: '2', title: 'Review', desc: 'See every AP grouped by network' },
          { num: '3', title: 'Approve', desc: 'You choose what to authorize' },
        ].map(step => (
          <div key={step.num} style={{ ...PS.card, padding: '14px 12px', textAlign: 'center' }}>
            <div style={{
              width: 32, height: 32, borderRadius: '50%', background: 'var(--aegis-accent)',
              color: 'var(--aegis-on-color)', fontWeight: 700, fontSize: 14, display: 'flex',
              alignItems: 'center', justifyContent: 'center', margin: '0 auto 8px',
            }}>
              {step.num}
            </div>
            <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 4 }}>
              {step.title}
            </div>
            <div style={{ fontSize: 10, color: 'var(--aegis-muted)' }}>
              {step.desc}
            </div>
          </div>
        ))}
      </div>

      <div style={PS.card}>
        <div style={{ padding: '14px 16px' }}>
          <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 8 }}>
            Scan Duration
          </div>
          <p style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.4, margin: '0 0 12px' }}>
            Longer scans help distinguish your infrastructure from temporary neighbor networks.
          </p>
          {(() => {
            const STEPS = [30, 60, 120, 180, 300]
            const idx = STEPS.indexOf(duration) >= 0 ? STEPS.indexOf(duration) : 1
            return (
              <>
                <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 12 }}>
                  <label htmlFor="duration-slider" style={{ display: 'none' }}>Scan duration</label>
                  <input
                    id="duration-slider"
                    type="range"
                    min="0"
                    max={STEPS.length - 1}
                    step="1"
                    value={idx}
                    onChange={e => onDurationChange(STEPS[parseInt(e.target.value)])}
                    style={{ flex: 1 }}
                  />
                  <div style={{
                    fontSize: 14, fontWeight: 700, color: 'var(--aegis-accent)',
                    width: 60, textAlign: 'right', fontVariantNumeric: 'tabular-nums',
                  }}>
                    {duration}s
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 6, fontSize: 10 }}>
                  {STEPS.map(v => (
                    <button key={v} onClick={() => onDurationChange(v)} style={{
                      flex: 1, padding: '6px 0', borderRadius: 4, fontSize: 10, fontWeight: 600,
                      cursor: 'pointer', transition: 'all 0.15s', border: 'none',
                      background: duration === v ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                      color: duration === v ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                    }}>{v}s</button>
                  ))}
                </div>
              </>
            )
          })()}
        </div>
      </div>

      <div style={{
        padding: '12px 14px', borderRadius: 6, fontSize: 10,
        background: 'color-mix(in srgb, var(--aegis-accent) 5%, transparent)',
        color: 'var(--aegis-muted)',
        border: '1px solid color-mix(in srgb, var(--aegis-accent) 25%, transparent)',
        lineHeight: 1.5,
      }}>
        <strong style={{ color: 'var(--aegis-text)', display: 'block', marginBottom: 4 }}>Tip:</strong>
        Try {Math.round(duration / 2)}s to start, then re-run with longer duration if needed.
      </div>
    </div>
  )
}
