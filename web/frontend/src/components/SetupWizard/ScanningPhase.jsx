export function ScanningPhase({
  progress,
  duration,
}) {
  const pct = duration > 0 ? Math.min(100, (progress.elapsed / duration) * 100) : 0

  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 24, padding: '16px 0' }}>
      <div style={{ position: 'relative', width: 160, height: 160 }}>
        <div style={{
          position: 'absolute', inset: 0, borderRadius: '50%',
          border: '2px solid var(--aegis-accent)', opacity: 0.2,
          animation: 'setupPulse 2s ease-out infinite',
        }} />
        <div style={{ position: 'absolute', inset: 20, borderRadius: '50%', border: '1px solid var(--aegis-border)' }} />
        <div style={{
          position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column',
          alignItems: 'center', justifyContent: 'center',
        }}>
          <div style={{ fontSize: 36, fontWeight: 800, color: 'var(--aegis-text)', lineHeight: 1, fontVariantNumeric: 'tabular-nums' }}>
            {progress.devices_found}
          </div>
          <div style={{ fontSize: 10, color: 'var(--aegis-muted)', marginTop: 2 }}>access points found</div>
        </div>
      </div>
      <div style={{ width: '100%', maxWidth: 360 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'var(--aegis-muted)', marginBottom: 8 }}>
          <span>Scanning for nearby access points...</span>
          <span style={{ fontVariantNumeric: 'tabular-nums' }}>{Math.round(progress.elapsed)}s / {duration}s</span>
        </div>
        <div style={{ width: '100%', height: 6, borderRadius: 4, background: 'var(--aegis-bg)', overflow: 'hidden' }}>
          <div style={{ height: '100%', borderRadius: 4, width: `${pct}%`, background: 'var(--aegis-accent)', transition: 'width 0.5s linear' }} />
        </div>
      </div>
      <p style={{ fontSize: 10, color: 'var(--aegis-muted)', textAlign: 'center', maxWidth: 320, lineHeight: 1.5 }}>
        This scan discovers nearby APs so you can authorize your known infrastructure. Your collection focus filters apply after setup completes.
      </p>
    </div>
  )
}
