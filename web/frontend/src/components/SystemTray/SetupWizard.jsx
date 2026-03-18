import { useState } from 'react'

export function SetupWizard() {
  const [step, setStep] = useState(1)
  const [detected, setDetected] = useState(null)
  const [msg, setMsg] = useState('')
  const [loading, setLoading] = useState(false)

  const detectHardware = async () => {
    setLoading(true)
    setMsg('')
    try {
      const res = await fetch('/api/setup/detect')
      const data = await res.json()
      setDetected(data)
      setStep(2)
    } catch (e) {
      setMsg('Detection failed: ' + e.message)
    }
    setLoading(false)
  }

  const autoSetup = async () => {
    setLoading(true)
    setMsg('Running auto-setup...')
    try {
      const res = await fetch('/api/hardware/auto_setup', { method: 'POST' })
      const data = await res.json()
      setMsg(data.message || data.status || 'Setup complete')
      setStep(3)
    } catch (e) {
      setMsg('Setup failed: ' + e.message)
    }
    setLoading(false)
  }

  return (
    <div className="p-3 text-xs space-y-3">
      {msg && <div className="px-2 py-1 rounded text-[10px]" style={{ background: 'var(--aegis-accent)', color: '#fff' }}>{msg}</div>}

      {/* Step indicators */}
      <div className="flex items-center gap-2 mb-2">
        {[1, 2, 3].map(s => (
          <div key={s} className="flex items-center gap-1">
            <span className="w-5 h-5 rounded-full flex items-center justify-center text-[10px] font-bold"
                  style={{
                    background: step >= s ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                    color: step >= s ? '#fff' : 'var(--aegis-muted)',
                    border: `1px solid ${step >= s ? 'var(--aegis-accent)' : 'var(--aegis-border)'}`,
                  }}>
              {s}
            </span>
            <span className="text-[10px]" style={{ color: step >= s ? 'var(--aegis-text)' : 'var(--aegis-muted)' }}>
              {s === 1 ? 'Detect' : s === 2 ? 'Review' : 'Configure'}
            </span>
            {s < 3 && <span style={{ color: 'var(--aegis-border)' }}>→</span>}
          </div>
        ))}
      </div>

      {/* Step 1: Detect */}
      {step === 1 && (
        <div>
          <p style={{ color: 'var(--aegis-muted)' }}>Scan for WiFi adapters, BLE interfaces, and GPS devices.</p>
          <button onClick={detectHardware} disabled={loading}
                  className="mt-2 px-3 py-1 rounded font-medium"
                  style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
            {loading ? 'Scanning...' : 'Detect Hardware'}
          </button>
        </div>
      )}

      {/* Step 2: Review */}
      {step === 2 && detected && (
        <div className="space-y-2">
          <div>
            <div className="font-medium">WiFi Adapters</div>
            {(Array.isArray(detected.wifi) ? detected.wifi : []).map((w, i) => (
              <div key={i} className="font-mono pl-2">{w.interface || w.name || JSON.stringify(w)}</div>
            ))}
            {(!detected.wifi || detected.wifi.length === 0) && <div style={{ color: 'var(--aegis-muted)' }} className="pl-2">None found</div>}
          </div>
          <div>
            <div className="font-medium">BLE Interfaces</div>
            {(Array.isArray(detected.ble) ? detected.ble : []).map((b, i) => (
              <div key={i} className="font-mono pl-2">{b.interface || b.name || JSON.stringify(b)}</div>
            ))}
            {(!detected.ble || detected.ble.length === 0) && <div style={{ color: 'var(--aegis-muted)' }} className="pl-2">None found</div>}
          </div>
          <div>
            <div className="font-medium">GPS</div>
            <div className="pl-2">{detected.gps?.found ? `Found: ${detected.gps.device || 'Yes'}` : 'Not detected'}</div>
          </div>
          <div className="flex gap-2 mt-2">
            <button onClick={() => setStep(1)} className="px-2 py-0.5 rounded border text-[10px]"
                    style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)' }}>
              Re-scan
            </button>
            <button onClick={autoSetup} disabled={loading}
                    className="px-3 py-1 rounded font-medium"
                    style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
              {loading ? 'Configuring...' : 'Auto-Configure'}
            </button>
          </div>
        </div>
      )}

      {/* Step 3: Done */}
      {step === 3 && (
        <div className="text-center py-4">
          <div className="text-lg mb-1" style={{ color: 'var(--aegis-success)' }}>✓</div>
          <div className="font-medium">Setup Complete</div>
          <p className="mt-1" style={{ color: 'var(--aegis-muted)' }}>
            Hardware configured. You can adjust individual settings in the Hardware tab.
          </p>
        </div>
      )}
    </div>
  )
}
