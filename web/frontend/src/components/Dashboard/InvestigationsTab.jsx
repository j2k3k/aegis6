import { useState, useCallback, useEffect } from 'react'
import { useEventStore } from '../../stores/eventStore'
import { useSystemStore } from '../../stores/systemStore'
import { formatRelativeTime } from '../../utils/formatTime'
import { SEVERITY_COLORS } from '../../utils/threatConstants'
import { SeverityBadge } from '../shared/SeverityBadge'
import { NoteCompose } from '../Timeline/NoteCompose'
import {
  createInvestigation, updateInvestigation, deleteInvestigation,
  fetchInvestigationDetail, removeItemFromInvestigation,
  generateInvestigationReport,
} from '../../hooks/useInvestigationActions'
import { showToast } from '../ActionToast'

const STATUS_COLORS = {
  open: 'var(--aegis-accent)',
  in_progress: 'var(--aegis-warning)',
  closed: 'var(--aegis-muted)',
}
const STATUS_LABELS = {
  open: 'Open',
  in_progress: 'In Progress',
  closed: 'Closed',
}
const SEVERITY_LABELS = {
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
}
const ITEM_TYPE_LABELS = {
  device: 'Device',
  alert: 'Alert',
  chain: 'Chain',
  cross_protocol: 'Cross-Protocol',
  ble_cluster: 'BLE Cluster',
  identity_rotation: 'ID Rotation',
  p2p_session: 'P2P Session',
  adversarial: 'Adversarial',
  rsn_change: 'RSN Change',
  countermeasure: 'Countermeasure',
}

// ── Create Investigation Dialog ─────────────────────────────────

function CreateDialog({ onCreated, onCancel }) {
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [severity, setSeverity] = useState('medium')
  const [saving, setSaving] = useState(false)

  const handleCreate = async () => {
    if (!title.trim()) return
    setSaving(true)
    const id = await createInvestigation({ title, description, severity })
    setSaving(false)
    if (id) onCreated(id)
  }

  return (
    <div className="px-4 py-3" style={{ borderBottom: '1px solid var(--aegis-border)' }}>
      <div className="text-xs font-semibold mb-2" style={{ color: 'var(--aegis-text)' }}>
        New Investigation
      </div>
      <input
        aria-label="Investigation title"
        value={title} onChange={e => setTitle(e.target.value)}
        placeholder="Investigation title..."
        className="w-full px-2 py-1 text-xs rounded border outline-none mb-1 font-medium"
        style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}
        autoFocus
        onKeyDown={e => { if (e.key === 'Enter' && e.ctrlKey) handleCreate() }}
      />
      <textarea
        aria-label="Investigation description"
        value={description} onChange={e => setDescription(e.target.value)}
        placeholder="Description / hypothesis..."
        rows={2}
        className="w-full px-2 py-1 text-xs rounded border outline-none resize-none mb-1"
        style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}
      />
      <div className="flex items-center gap-2 mb-2">
        <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>Severity:</span>
        {['low', 'medium', 'high', 'critical'].map(s => (
          <button key={s} onClick={() => setSeverity(s)}
            className="px-1.5 py-0.5 rounded text-[9px] font-medium cursor-pointer btn-hover-glow"
            style={{
              background: severity === s ? SEVERITY_COLORS[s] : 'var(--aegis-bg)',
              color: severity === s ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
              border: `1px solid ${severity === s ? 'transparent' : 'var(--aegis-border)'}`,
            }}>
            {SEVERITY_LABELS[s]}
          </button>
        ))}
      </div>
      <div className="flex gap-2">
        <button onClick={handleCreate} disabled={saving || !title.trim()}
          className="px-3 py-1 text-xs rounded font-medium btn-hover-glow"
          style={{
            background: title.trim() ? 'var(--aegis-accent)' : 'var(--aegis-bg3)',
            color: title.trim() ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
          }}>
          {saving ? '...' : 'Create'}
        </button>
        <button onClick={onCancel}
          className="px-3 py-1 text-xs rounded font-medium btn-hover-glow"
          style={{ background: 'var(--aegis-bg)', color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
          Cancel
        </button>
      </div>
    </div>
  )
}


// ── Investigation Card (list item) ──────────────────────────────

function InvestigationCard({ inv, onClick }) {
  return (
    <div onClick={onClick}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onClick() } }}
      className="px-4 py-3 border-b cursor-pointer"
      style={{ borderColor: 'var(--aegis-border)', ':hover': { background: 'var(--aegis-bg2)' } }}
      onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg2)'}
      onMouseLeave={e => e.currentTarget.style.background = 'transparent'}>
      <div className="flex items-center gap-2 mb-1">
        <span className="text-xs font-semibold" style={{ color: 'var(--aegis-text)', flex: 1 }}>
          {inv.title}
        </span>
        <span className="px-1.5 py-0.5 rounded text-[9px] font-medium"
          style={{ background: STATUS_COLORS[inv.status], color: 'var(--aegis-on-color)' }}>
          {STATUS_LABELS[inv.status] || inv.status}
        </span>
        <SeverityBadge severity={inv.severity} size="xs" />
      </div>
      <div className="flex items-center gap-3 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
        {inv.operator && <span>{inv.operator}</span>}
        <span>{inv.item_count || 0} items</span>
        {inv.auto_created && <span style={{ color: 'var(--aegis-accent)' }}>auto</span>}
        <span style={{ marginLeft: 'auto' }}>{formatRelativeTime(inv.updated_at)}</span>
      </div>
    </div>
  )
}


// ── Investigation Detail View (case file) ───────────────────────

function InvestigationDetail({ invId, onBack }) {
  const [detail, setDetail] = useState(null)
  const [loading, setLoading] = useState(true)
  const [editingStatus, setEditingStatus] = useState(false)

  const load = useCallback(async (retries = 5) => {
    setLoading(true)
    for (let i = 0; i < retries; i++) {
      const data = await fetchInvestigationDetail(invId, { silent: true })
      if (data && !data.error) {
        setDetail(data)
        setLoading(false)
        return
      }
      // Write queue hasn't flushed yet — wait and retry with increasing delay
      if (i < retries - 1) await new Promise(r => setTimeout(r, 500 + i * 400))
    }
    setDetail(null)
    setLoading(false)
  }, [invId])

  useEffect(() => { load() }, [load])

  // Small delay before reload — write queue needs time to flush
  const reloadAfterWrite = useCallback(() => {
    setTimeout(() => load(), 800)
  }, [load])

  const handleStatusChange = async (newStatus) => {
    await updateInvestigation(invId, { status: newStatus })
    setEditingStatus(false)
    reloadAfterWrite()
  }

  const handleSeverityChange = async (newSev) => {
    await updateInvestigation(invId, { severity: newSev })
    reloadAfterWrite()
  }

  const handleRemoveItem = async (itemId) => {
    const ok = await removeItemFromInvestigation(invId, itemId)
    if (ok) reloadAfterWrite()
  }

  const handleGenerateReport = async () => {
    const path = await generateInvestigationReport(invId)
    if (path) {
      // Open the just-generated report (it's now the latest)
      window.open('/api/reports/latest', '_blank', 'noopener')
    }
  }

  const handleDelete = async () => {
    const ok = await deleteInvestigation(invId)
    if (ok) onBack()
  }

  if (loading) {
    return (
      <div className="p-4 text-xs" style={{ color: 'var(--aegis-muted)' }}>Loading case file...</div>
    )
  }
  if (!detail) {
    return (
      <div className="p-4 text-xs" style={{ color: 'var(--aegis-danger)' }}>
        Investigation not found. <button onClick={onBack} className="underline">Back</button>
      </div>
    )
  }

  const items = detail.items || []
  const notes = detail.notes || []
  const timeline = detail.timeline || []

  // Group items by type
  const grouped = {}
  items.forEach(item => {
    const type = item.item_type
    if (!grouped[type]) grouped[type] = []
    grouped[type].push(item)
  })

  return (
    <div className="flex flex-col h-full overflow-auto">
      {/* Header */}
      <div className="px-4 py-3 shrink-0" style={{ borderBottom: '1px solid var(--aegis-border)' }}>
        <div className="flex items-center gap-2 mb-1">
          <button onClick={onBack} className="text-[10px] px-1"
            style={{ color: 'var(--aegis-accent)', background: 'none', border: 'none', cursor: 'pointer' }}>
            ← Back
          </button>
          <span className="text-sm font-bold" style={{ color: 'var(--aegis-text)', flex: 1 }}>
            {detail.title}
          </span>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {/* Status pills */}
          {editingStatus ? (
            ['open', 'in_progress', 'closed'].map(s => (
              <button key={s} onClick={() => handleStatusChange(s)}
                className="px-2 py-0.5 rounded text-[9px] font-medium cursor-pointer btn-hover-glow"
                style={{
                  background: detail.status === s ? STATUS_COLORS[s] : 'var(--aegis-bg)',
                  color: detail.status === s ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  border: `1px solid ${detail.status === s ? 'transparent' : 'var(--aegis-border)'}`,
                }}>
                {STATUS_LABELS[s]}
              </button>
            ))
          ) : (
            <button onClick={() => setEditingStatus(true)}
              className="px-2 py-0.5 rounded text-[9px] font-medium cursor-pointer btn-hover-glow"
              style={{ background: STATUS_COLORS[detail.status], color: 'var(--aegis-on-color)' }}>
              {STATUS_LABELS[detail.status] || detail.status}
            </button>
          )}
          {/* Severity pills */}
          {['low', 'medium', 'high', 'critical'].map(s => (
            <button key={s} onClick={() => handleSeverityChange(s)}
              className="px-1.5 py-0.5 rounded text-[9px] font-medium cursor-pointer btn-hover-glow"
              style={{
                background: detail.severity === s ? SEVERITY_COLORS[s] : 'transparent',
                color: detail.severity === s ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                border: detail.severity === s ? 'none' : '1px solid var(--aegis-border)',
              }}>
              {SEVERITY_LABELS[s]}
            </button>
          ))}
          <span className="text-[10px]" style={{ color: 'var(--aegis-muted)', marginLeft: 'auto' }}>
            {detail.operator} · {formatRelativeTime(detail.created_at)}
          </span>
        </div>
        {detail.description && (
          <div className="text-xs mt-2" style={{ color: 'var(--aegis-text)', lineHeight: 1.4 }}>
            {detail.description}
          </div>
        )}
        {/* Action buttons */}
        <div className="flex gap-2 mt-2">
          <button onClick={handleGenerateReport}
            className="px-2 py-1 text-[10px] rounded font-medium btn-hover-glow"
            style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
            Generate Report
          </button>
          <button onClick={handleDelete}
            className="px-2 py-1 text-[10px] rounded font-medium btn-hover-glow"
            style={{ background: 'var(--aegis-danger)', color: 'var(--aegis-on-color)' }}>
            Delete
          </button>
          <button onClick={load}
            className="px-2 py-1 text-[10px] rounded font-medium btn-hover-glow"
            style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-muted)' }}>
            Refresh
          </button>
        </div>
      </div>

      {/* Evidence sections by type */}
      <div className="flex-1 overflow-auto">
        {Object.keys(grouped).length === 0 ? (
          <div className="px-4 py-6 text-center text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
            No evidence collected yet. Add devices or indicators from the Investigate view.
          </div>
        ) : (
          Object.entries(grouped).map(([type, typeItems]) => (
            <div key={type}>
              <div className="px-4 py-2 text-[10px] font-bold uppercase"
                style={{ color: 'var(--aegis-accent)', background: 'var(--aegis-bg2)', borderBottom: '1px solid var(--aegis-border)' }}>
                {ITEM_TYPE_LABELS[type] || type} ({typeItems.length})
              </div>
              {typeItems.map(item => (
                <div key={item.id} className="px-4 py-2 border-b flex items-start gap-2"
                  style={{ borderColor: 'var(--aegis-border)' }}>
                  <div className="flex-1 min-w-0">
                    <div className="text-xs font-medium" style={{ color: 'var(--aegis-text)' }}>
                      {item.item_label || item.item_id}
                    </div>
                    <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                      {item.added_by} · {formatRelativeTime(item.added_at)}
                    </div>
                  </div>
                  <button onClick={() => handleRemoveItem(item.id)}
                    style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--aegis-muted)', padding: 2 }}>
                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                      strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M18 6 6 18" /><path d="M6 6l12 12" />
                    </svg>
                  </button>
                </div>
              ))}
            </div>
          ))
        )}

        {/* Investigation Notes */}
        <div>
          <div className="px-4 py-2 text-[10px] font-bold uppercase"
            style={{ color: 'var(--aegis-accent)', background: 'var(--aegis-bg2)', borderBottom: '1px solid var(--aegis-border)' }}>
            Investigation Notes ({notes.length})
          </div>
          <NoteCompose investigationId={invId} onSave={reloadAfterWrite} />
          {notes.map(n => (
            <div key={n.id} className="px-4 py-2 border-b" style={{ borderColor: 'var(--aegis-border)' }}>
              {n.title && (
                <div className="text-xs font-semibold mb-0.5" style={{ color: 'var(--aegis-text)' }}>{n.title}</div>
              )}
              <div className="flex items-center gap-2 mb-0.5">
                {n.operator && <span className="text-[10px] font-bold" style={{ color: 'var(--aegis-success)' }}>{n.operator}</span>}
                {n.tag && <span className="px-1 py-0.5 rounded text-[9px] font-medium" style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>{n.tag}</span>}
                <span className="text-[10px]" style={{ color: 'var(--aegis-muted)', marginLeft: 'auto' }}>{formatRelativeTime(n.timestamp)}</span>
              </div>
              <div className="text-xs" style={{ color: 'var(--aegis-text)', lineHeight: 1.4, whiteSpace: 'pre-wrap' }}>{n.note}</div>
            </div>
          ))}
        </div>

        {/* Audit Timeline */}
        {timeline.length > 0 && (
          <div>
            <div className="px-4 py-2 text-[10px] font-bold uppercase"
              style={{ color: 'var(--aegis-accent)', background: 'var(--aegis-bg2)', borderBottom: '1px solid var(--aegis-border)' }}>
              Audit Trail ({timeline.length})
            </div>
            {timeline.map(entry => (
              <div key={entry.id} className="px-4 py-1.5 border-b flex items-center gap-2"
                style={{ borderColor: 'var(--aegis-border)' }}>
                <span className="text-[10px] font-medium" style={{ color: 'var(--aegis-text)' }}>{entry.action}</span>
                <span className="text-[10px]" style={{ color: 'var(--aegis-muted)', flex: 1 }}>{entry.details}</span>
                <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                  {entry.operator} · {formatRelativeTime(entry.timestamp)}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}


// ── Main Tab Component ──────────────────────────────────────────

export function InvestigationsTab() {
  const investigations = useEventStore(s => s.investigations)
  const [showCreate, setShowCreate] = useState(false)
  const [selectedId, setSelectedId] = useState(null)
  const [statusFilter, setStatusFilter] = useState('')

  // If viewing a detail, show it
  if (selectedId) {
    return <InvestigationDetail invId={selectedId} onBack={() => setSelectedId(null)} />
  }

  const filtered = statusFilter
    ? investigations.filter(i => i.status === statusFilter)
    : investigations

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="px-4 py-2 flex items-center gap-2 shrink-0"
        style={{ borderBottom: '1px solid var(--aegis-border)', background: 'var(--aegis-bg2)' }}>
        <button onClick={() => setShowCreate(!showCreate)}
          className="px-3 py-1 text-xs rounded font-medium btn-hover-glow"
          style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
          + New
        </button>
        {/* Status filter */}
        {['', 'open', 'in_progress', 'closed'].map(s => (
          <button key={s} onClick={() => setStatusFilter(s)}
            className="px-2 py-0.5 rounded text-[10px] font-medium cursor-pointer btn-hover-glow"
            style={{
              background: statusFilter === s ? 'var(--aegis-bg3)' : 'transparent',
              color: statusFilter === s ? 'var(--aegis-text)' : 'var(--aegis-muted)',
              border: 'none',
            }}>
            {s ? (STATUS_LABELS[s] || s) : 'All'}
          </button>
        ))}
        <span className="text-[10px] ml-auto" style={{ color: 'var(--aegis-muted)' }}>
          {filtered.length} investigation{filtered.length !== 1 ? 's' : ''}
        </span>
      </div>

      {/* Create form */}
      {showCreate && (
        <CreateDialog
          onCreated={(id) => { setShowCreate(false); setSelectedId(id) }}
          onCancel={() => setShowCreate(false)}
        />
      )}

      {/* List */}
      <div className="flex-1 overflow-auto">
        {filtered.length === 0 ? (
          <div className="px-4 py-8 text-center text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
            {investigations.length === 0
              ? 'No investigations yet. Create one or add a device from the Investigate view.'
              : 'No investigations match this filter.'}
          </div>
        ) : (
          filtered.map(inv => (
            <InvestigationCard
              key={inv.id}
              inv={inv}
              onClick={() => setSelectedId(inv.id)}
            />
          ))
        )}
      </div>
    </div>
  )
}
