import { useState, useEffect, useRef } from 'react'
import { apiFetch } from '../../hooks/useApi'
import { downloadApiFile, openApiDocument } from '../../lib/apiAuth'

export function SettingsPanel() {
  const [msg, setMsg] = useState('')
  const [reportTitle, setReportTitle] = useState('')

  // Agent state
  const [agent, setAgent] = useState({ enabled: false, available: false, provider: '', model: '', reason: '' })
  const [agentLoading, setAgentLoading] = useState(true)
  const [toggling, setToggling] = useState(false)
  const flashTimerRef = useRef(null)

  const flash = (text, duration = 3000) => {
    if (flashTimerRef.current) clearTimeout(flashTimerRef.current)
    setMsg(text)
    flashTimerRef.current = setTimeout(() => setMsg(''), duration)
  }

  const getErrorMessage = (data, fallback) => data?.error || data?.message || fallback

  // Fetch agent status on mount
  useEffect(() => {
    apiFetch('/api/agent/status').then(d => {
      if (d) setAgent(d)
      setAgentLoading(false)
    })
    return () => {
      if (flashTimerRef.current) clearTimeout(flashTimerRef.current)
    }
  }, [])

  const toggleAgent = async () => {
    setToggling(true)
    const data = await apiFetch('/api/agent/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: !agent.enabled }),
    }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      flash(`Error: ${getErrorMessage(data, 'Failed to toggle analyst')}`)
    } else if (data) {
      setAgent(data)
      flash(data.enabled
        ? (data.available ? 'Aegis Analyst enabled' : `Analyst enabled but unavailable: ${data.reason || 'unknown'}`)
        : 'Aegis Analyst disabled')
    } else {
      flash('Error toggling Analyst')
    }
    setToggling(false)
  }

  const toggleCountermeasures = async () => {
    const data = await apiFetch('/api/countermeasures/toggle', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      flash(`Error: ${getErrorMessage(data, 'Failed to toggle countermeasures')}`)
    } else if (data) {
      flash(`Countermeasures: ${data.active ? 'ACTIVE' : 'INACTIVE'}`)
    } else {
      flash('Error: Failed to toggle countermeasures')
    }
  }

  const generateReport = async () => {
    flash('Generating report...', 10000)
    const data = await apiFetch('/api/reports/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: reportTitle || undefined }),
    }, { retries: 1, allowHttpError: true })
    if (data?.error) {
      flash(`Error: ${getErrorMessage(data, 'Failed to generate report')}`)
    } else if (data) {
      flash(data.path ? `Report saved: ${data.path}` : data.error || 'Done')
    } else {
      flash('Error: Failed to generate report')
    }
  }

  const exportCsv = async () => {
    try {
      await downloadApiFile('/api/export/csv', 'signals.csv')
      flash('CSV download started')
    } catch (err) {
      flash(`Error: CSV download failed${err?.message ? ` (${err.message})` : ''}`)
    }
  }
  const exportPcap = async () => {
    try {
      await downloadApiFile('/api/export/pcap', 'capture.pcap')
      flash('PCAP download started')
    } catch (err) {
      flash(`Error: PCAP download failed${err?.message ? ` (${err.message})` : ''}`)
    }
  }
  const viewReport = () => { openApiDocument('/api/reports/latest') }

  return (
    <div className="p-3 text-xs space-y-3">
      {msg && <div className="px-2 py-1 rounded text-[10px]" style={{ background: 'var(--aegis-accent)', color: '#fff' }}>{msg}</div>}

      {/* Aegis Analyst */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>Aegis Analyst (AI)</div>
        {agentLoading ? (
          <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>Checking...</div>
        ) : (
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <button onClick={toggleAgent} disabled={toggling}
                      className="px-3 py-1 rounded border text-[10px] font-medium"
                      style={{
                        background: 'var(--aegis-bg)',
                        borderColor: agent.enabled ? 'var(--aegis-success)' : 'var(--aegis-border)',
                        color: agent.enabled ? 'var(--aegis-success)' : 'var(--aegis-text)',
                        opacity: toggling ? 0.5 : 1,
                      }}>
                {toggling ? '...' : agent.enabled ? 'Enabled' : 'Disabled'}
              </button>
              {agent.enabled && (
                <span className="text-[10px]" style={{ color: agent.available ? 'var(--aegis-success)' : 'var(--aegis-warning)' }}>
                  {agent.available ? '● Connected' : '● Unavailable'}
                </span>
              )}
            </div>
            <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
              {agent.provider || 'ollama'} / {agent.model || 'llama3.1:8b'}
              {agent.enabled && !agent.available && agent.reason && (
                <span style={{ color: 'var(--aegis-warning)' }}> — {agent.reason}</span>
              )}
            </div>
          </div>
        )}
      </div>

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
        <div className="flex gap-2 flex-wrap">
          <button onClick={async () => {
                    const data = await apiFetch('/api/cleanup', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
                    if (data?.error) flash(`Error: ${getErrorMessage(data, 'Failed to queue cleanup')}`)
                    else if (data) flash('Cleanup queued')
                    else flash('Error: Failed to queue cleanup')
                  }}
                  className="px-2 py-0.5 rounded border text-[10px] font-medium"
                  style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-warning)', color: 'var(--aegis-warning)' }}>
            Cleanup Old Data
          </button>
          <button onClick={async () => {
                    if (!confirm('This will wipe ALL collected data, alerts, and trained models. Config and authorized devices are kept. Continue?')) return
                    const data = await apiFetch('/api/system/reset', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
                    if (data?.error) {
                      flash(`Error: ${getErrorMessage(data, 'Reset failed')}`)
                    } else if (data) {
                      flash(`Reset complete - cleared ${data.cleared_tables} tables`)
                      setTimeout(() => window.location.reload(), 1500)
                    } else flash('Error: Reset failed')
                  }}
                  className="px-2 py-0.5 rounded border text-[10px] font-medium"
                  style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-danger)', color: 'var(--aegis-danger)' }}>
            Full Reset
          </button>
        </div>
      </div>
    </div>
  )
}
