import { useState } from 'react'

export function SettingsPanel() {
  const [msg, setMsg] = useState('')
  const [reportTitle, setReportTitle] = useState('')

  const flash = (text) => { setMsg(text); setTimeout(() => setMsg(''), 3000) }

  const toggleCountermeasures = async () => {
    try {
      const res = await fetch('/api/countermeasures/toggle', { method: 'POST' })
      const data = await res.json()
      flash(`Countermeasures: ${data.active ? 'ACTIVE' : 'INACTIVE'}`)
    } catch (err) {
      console.error('[SettingsPanel] toggle countermeasures failed:', err.message)
      flash('Error: ' + err.message)
    }
  }

  const generateReport = async () => {
    flash('Generating report...')
    try {
      const res = await fetch('/api/reports/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: reportTitle || undefined }),
      })
      const data = await res.json()
      flash(data.path ? `Report saved: ${data.path}` : data.error || 'Done')
    } catch (e) {
      flash('Error: ' + e.message)
    }
  }

  const exportCsv = () => { window.open('/api/export/csv', '_blank') }
  const exportPcap = () => { window.open('/api/export/pcap', '_blank') }
  const viewReport = () => { window.open('/api/reports/latest', '_blank') }

  return (
    <div className="p-3 text-xs space-y-3">
      {msg && <div className="px-2 py-1 rounded text-[10px]" style={{ background: 'var(--aegis-accent)', color: '#fff' }}>{msg}</div>}

      {/* Countermeasures */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>Countermeasures</div>
        <button onClick={toggleCountermeasures}
                className="px-3 py-1 rounded border text-[10px] font-medium"
                style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-danger)', color: 'var(--aegis-danger)' }}>
          Toggle Countermeasures
        </button>
      </div>

      {/* Reports */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>Reports</div>
        <div className="flex items-center gap-2">
          <input value={reportTitle} onChange={e => setReportTitle(e.target.value)}
                 placeholder="Report title (optional)"
                 className="flex-1 px-2 py-0.5 rounded border outline-none"
                 style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
          <button onClick={generateReport}
                  className="px-2 py-0.5 rounded text-[10px] font-medium"
                  style={{ background: 'var(--aegis-accent)', color: '#fff' }}>
            Generate
          </button>
          <button onClick={viewReport}
                  className="px-2 py-0.5 rounded border text-[10px] font-medium"
                  style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}>
            View Latest
          </button>
        </div>
      </div>

      {/* Exports */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>Export Data</div>
        <div className="flex gap-2">
          <button onClick={exportCsv}
                  className="px-2 py-0.5 rounded border text-[10px] font-medium"
                  style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}>
            Export CSV
          </button>
          <button onClick={exportPcap}
                  className="px-2 py-0.5 rounded border text-[10px] font-medium"
                  style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}>
            Export PCAP
          </button>
        </div>
      </div>

      {/* Cleanup */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>Maintenance</div>
        <button onClick={async () => {
                  try {
                    await fetch('/api/cleanup', { method: 'POST' })
                    flash('Cleanup queued')
                  } catch (err) {
                    console.error('[SettingsPanel] cleanup failed:', err.message)
                    flash('Error: ' + err.message)
                  }
                }}
                className="px-2 py-0.5 rounded border text-[10px] font-medium"
                style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-warning)', color: 'var(--aegis-warning)' }}>
          Clear Chains & Cleanup DB
        </button>
      </div>
    </div>
  )
}
