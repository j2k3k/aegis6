import { useState, useEffect } from 'react'

const STEPS = [
  { num: 1, label: 'Detect' },
  { num: 2, label: 'Review' },
  { num: 3, label: 'OUI Database' },
  { num: 4, label: 'Complete' },
]

export function SetupWizard() {
  const [step, setStep] = useState(1)
  const [detected, setDetected] = useState(null)
  const [msg, setMsg] = useState('')
  const [loading, setLoading] = useState(false)
  const [ouiStatus, setOuiStatus] = useState(null)
  const [ouiDownloading, setOuiDownloading] = useState(false)

  // Check OUI status on mount and when entering step 3
  useEffect(() => {
    if (step === 3) checkOuiStatus()
  }, [step])

  const checkOuiStatus = async () => {
    try {
      const res = await fetch('/api/system/oui/status')
      const data = await res.json()
      setOuiStatus(data)
    } catch (e) {
      console.error('[SetupWizard] OUI status check failed:', e.message)
    }
  }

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
      setMsg(data.message || data.status || 'Hardware configured')
      setStep(3)
    } catch (e) {
      setMsg('Setup failed: ' + e.message)
    }
    setLoading(false)
  }

  const downloadOui = async () => {
    setOuiDownloading(true)
    setMsg('Downloading IEEE OUI database...')
    try {
      const res = await fetch('/api/system/oui/download', { method: 'POST' })
      const data = await res.json()
      if (data.status === 'ok') {
        setMsg(data.message)
        await checkOuiStatus()
      } else {
        setMsg('Download failed: ' + (data.message || 'Unknown error'))
      }
    } catch (e) {
      setMsg('Download failed: ' + e.message)
    }
    setOuiDownloading(false)
  }

  const completeSetup = async () => {
    setLoading(true)
    try {
      await fetch('/api/setup/complete', { method: 'POST' })
      setStep(4)
    } catch (e) {
      setMsg('Failed to save: ' + e.message)
    }
    setLoading(false)
  }

  return (
    <div className="p-3 text-xs space-y-3">
      {msg && (
        <div className="px-2 py-1 rounded text-[10px]"
             style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
          {msg}
        </div>
      )}

      {/* Step indicators */}
      <div className="flex items-center gap-1.5 mb-2 flex-wrap">
        {STEPS.map(s => (
          <div key={s.num} className="flex items-center gap-1">
            <span className="w-5 h-5 rounded-full flex items-center justify-center text-[10px] font-bold"
                  style={{
                    background: step >= s.num ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                    color: step >= s.num ? '#fff' : 'var(--aegis-muted)',
                    border: `1px solid ${step >= s.num ? 'var(--aegis-accent)' : 'var(--aegis-border)'}`,
                  }}>
              {step > s.num ? '✓' : s.num}
            </span>
            <span className="text-[10px]" style={{ color: step >= s.num ? 'var(--aegis-text)' : 'var(--aegis-muted)' }}>
              {s.label}
            </span>
            {s.num < STEPS.length && <span style={{ color: 'var(--aegis-border)' }}>→</span>}
          </div>
        ))}
      </div>

      {/* Step 1: Detect */}
      {step === 1 && (
        <div>
          <p style={{ color: 'var(--aegis-muted)' }}>
            Welcome to Aegis-6. Let's scan for WiFi adapters, BLE interfaces, and GPS devices.
          </p>
          <button onClick={detectHardware} disabled={loading}
                  className="mt-2 px-3 py-1 rounded font-medium"
                  style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
            {loading ? 'Scanning...' : 'Detect Hardware'}
          </button>
        </div>
      )}

      {/* Step 2: Review + Auto-Configure */}
      {step === 2 && detected && (
        <div className="space-y-2">
          <HardwareItem label="WiFi Adapters" items={detected.wifi} />
          <HardwareItem label="BLE Interfaces" items={detected.ble} />
          <div>
            <div className="font-medium">GPS</div>
            <div className="pl-2" style={{ color: detected.gps?.found ? 'var(--aegis-text)' : 'var(--aegis-muted)' }}>
              {detected.gps?.found ? `Found: ${detected.gps.device || 'Yes'}` : 'Not detected'}
            </div>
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

      {/* Step 3: OUI Database Download */}
      {step === 3 && (
        <div className="space-y-2">
          <p style={{ color: 'var(--aegis-muted)' }}>
            The OUI database maps MAC address prefixes to device manufacturers.
            This is required for vendor identification.
          </p>

          {ouiStatus && ouiStatus.found ? (
            <div className="px-2 py-1.5 rounded border"
                 style={{ borderColor: 'var(--aegis-success)', background: 'var(--aegis-bg)' }}>
              <div className="flex items-center gap-1.5">
                <span style={{ color: 'var(--aegis-success)' }}>✓</span>
                <span>OUI database loaded — <strong>{ouiStatus.loaded?.toLocaleString()}</strong> vendors</span>
              </div>
              <div className="text-[10px] mt-0.5" style={{ color: 'var(--aegis-muted)' }}>
                {ouiStatus.size_kb} KB • Updated {ouiStatus.modified}
              </div>
            </div>
          ) : (
            <div className="px-2 py-1.5 rounded border"
                 style={{ borderColor: 'var(--aegis-warning)', background: 'var(--aegis-bg)' }}>
              <div className="flex items-center gap-1.5">
                <span style={{ color: 'var(--aegis-warning)' }}>⚠</span>
                <span>OUI database not found — vendor lookup is disabled</span>
              </div>
            </div>
          )}

          <div className="flex gap-2 mt-2">
            <button onClick={downloadOui} disabled={ouiDownloading}
                    className="px-3 py-1 rounded font-medium"
                    style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
              {ouiDownloading ? 'Downloading...' : ouiStatus?.found ? 'Re-download OUI' : 'Download OUI Database'}
            </button>
            <button onClick={completeSetup} disabled={loading}
                    className="px-3 py-1 rounded font-medium border"
                    style={{
                      background: ouiStatus?.found ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                      color: ouiStatus?.found ? '#fff' : 'var(--aegis-muted)',
                      borderColor: ouiStatus?.found ? 'var(--aegis-accent)' : 'var(--aegis-border)',
                    }}>
              {loading ? 'Saving...' : 'Finish Setup'}
            </button>
          </div>
          {!ouiStatus?.found && (
            <p className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
              You can skip this step and download later from System Tray → OUI tab.
            </p>
          )}
        </div>
      )}

      {/* Step 4: Done */}
      {step === 4 && (
        <div className="text-center py-4">
          <div className="text-lg mb-1" style={{ color: 'var(--aegis-success)' }}>✓</div>
          <div className="font-medium">Setup Complete</div>
          <p className="mt-1" style={{ color: 'var(--aegis-muted)' }}>
            Hardware configured{ouiStatus?.found ? ` and ${ouiStatus.loaded?.toLocaleString()} OUI vendors loaded` : ''}.
            Adjust settings anytime in the System Tray.
          </p>
        </div>
      )}
    </div>
  )
}

function HardwareItem({ label, items }) {
  const list = Array.isArray(items) ? items : []
  return (
    <div>
      <div className="font-medium">{label}</div>
      {list.length > 0 ? list.map((w, i) => (
        <div key={i} className="font-mono pl-2">{w.interface || w.name || JSON.stringify(w)}</div>
      )) : (
        <div style={{ color: 'var(--aegis-muted)' }} className="pl-2">None found</div>
      )}
    </div>
  )
}
