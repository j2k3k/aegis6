import { useState, useEffect, useCallback } from 'react'
import { showToast } from './ActionToast'
import { apiFetch } from '../hooks/useApi'
import { overlay } from './panelStyles'
import { IconUpload, IconGrid, IconHexagon } from './Icons'

export function ExportPanel({ onClose }) {
  const [reports, setReports] = useState([])
  const [generating, setGenerating] = useState(false)
  const [reportTitle, setReportTitle] = useState('')
  const [reportNotes, setReportNotes] = useState('')

  const fetchReports = useCallback(async () => {
    const data = await apiFetch('/api/reports')
    if (data) setReports(data)
  }, [])

  useEffect(() => { fetchReports() }, [fetchReports])

  useEffect(() => {
    const handler = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose])

  const generateReport = async () => {
    setGenerating(true)
    const data = await apiFetch('/api/reports/generate', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: reportTitle || undefined, notes: reportNotes }),
    }, { retries: 1 })
    if (data) {
      showToast('Report generated')
      setReportTitle('')
      setReportNotes('')
      fetchReports()
    } else { showToast('Report generation failed', 'error') }
    setGenerating(false)
  }

  const downloadFile = async (url, fallbackName) => {
    try {
      const res = await fetch(url, { credentials: 'same-origin' })
      if (!res.ok) { showToast(`Download failed (${res.status})`, 'error'); return }
      const blob = await res.blob()
      const a = document.createElement('a')
      const disposition = res.headers.get('Content-Disposition')
      const filename = disposition?.match(/filename="?(.+?)"?$/)?.[1] || fallbackName
      a.href = URL.createObjectURL(blob)
      a.download = filename
      a.click()
      URL.revokeObjectURL(a.href)
      showToast(`${fallbackName} download started`)
    } catch { showToast('Download failed', 'error') }
  }

  const downloadCSV = () => downloadFile('/api/export/csv', 'signals.csv')
  const downloadPCAP = () => downloadFile('/api/export/pcap', 'capture.pcap')

  const viewReport = () => {
    window.open('/api/reports/latest', '_blank')
  }

  return (
    <div style={overlay} onClick={onClose} role="dialog" aria-modal="true" aria-label="Export & Reports">
      <div className="w-full max-w-lg max-h-[80vh] overflow-auto rounded-lg"
           style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}
           onClick={e => e.stopPropagation()}>
        {/* Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b" style={{ borderColor: 'var(--aegis-border)' }}>
          <span className="text-sm font-bold flex items-center gap-2" style={{ color: 'var(--aegis-text)' }}><IconUpload size={14} /> Export & Reports</span>
          <button onClick={onClose} className="px-2 py-0.5 rounded text-xs"
                  style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }} aria-label="Close">Close</button>
        </div>

        <div className="p-4 space-y-4">
          {/* Quick exports */}
          <div>
            <div className="text-xs font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>Quick Export</div>
            <div className="flex gap-2">
              <button onClick={downloadCSV} className="flex-1 py-3 rounded text-xs font-bold flex flex-col items-center gap-1"
                      style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-text)' }}>
                <IconGrid size={18} style={{ color: 'var(--aegis-accent)' }} />
                <span>Signal Data (CSV)</span>
                <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>Up to 100k rows</span>
              </button>
              <button onClick={downloadPCAP} className="flex-1 py-3 rounded text-xs font-bold flex flex-col items-center gap-1"
                      style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-text)' }}>
                <IconHexagon size={18} style={{ color: 'var(--aegis-accent)' }} />
                <span>Latest PCAP</span>
                <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>Raw packet capture</span>
              </button>
            </div>
          </div>

          {/* Generate report */}
          <div>
            <div className="text-xs font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>Generate Report</div>
            <div className="space-y-2">
              <input type="text" value={reportTitle} onChange={e => setReportTitle(e.target.value)}
                     placeholder="Report title (optional)"
                     className="w-full px-3 py-1.5 rounded border text-xs outline-none"
                     style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
              <textarea value={reportNotes} onChange={e => setReportNotes(e.target.value)}
                        placeholder="Notes / observations to include..."
                        rows={3}
                        className="w-full px-3 py-1.5 rounded border text-xs outline-none resize-none"
                        style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
              <div className="flex gap-2">
                <button onClick={generateReport} disabled={generating}
                        className="px-4 py-2 rounded text-xs font-bold flex items-center gap-2"
                        style={{ background: 'var(--aegis-accent)', color: '#fff', opacity: generating ? 0.7 : 1 }}>
                  {generating && (
                    <span className="inline-block w-3 h-3 border-2 border-white/30 border-t-white rounded-full"
                          style={{ animation: 'spin 0.8s linear infinite' }} />
                  )}
                  {generating ? 'Generating...' : 'Generate HTML Report'}
                </button>
                {reports.length > 0 && (
                  <button onClick={viewReport} className="px-4 py-2 rounded text-xs font-medium"
                          style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-text)', border: '1px solid var(--aegis-border)' }}>
                    View Latest Report
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Past reports */}
          {reports.length > 0 && (
            <div>
              <div className="text-xs font-medium mb-2" style={{ color: 'var(--aegis-muted)' }}>
                Past Reports ({reports.length})
              </div>
              <div className="space-y-1 max-h-40 overflow-auto">
                {reports.map((r, i) => (
                  <div key={i} className="flex items-center justify-between px-3 py-1.5 rounded text-xs"
                       style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                    <span style={{ color: 'var(--aegis-text)' }}>{r.title || r.filename}</span>
                    <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                      {r.created_at ? new Date(r.created_at * 1000).toLocaleString() : ''}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
