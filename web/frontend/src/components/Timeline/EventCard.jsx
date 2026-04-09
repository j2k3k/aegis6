import { useState, useCallback } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { useUIStore } from '../../stores/uiStore'
import { ContextMenu } from '../ContextMenu'
import { showToast } from '../ActionToast'
import { IconCheck } from '../Icons'
import { TYPE_STYLES, SEVERITY_COLORS, formatTime, formatRelativeTime, MacLabel } from './EventCardUtils'
import { SeverityBadge } from '../shared/SeverityBadge'
import { NoteContent } from './NoteContent'
import { getMenuItems } from './EventCardMenus'
import { updateNote, deleteNote, restoreNote } from '../../hooks/useNoteActions'

export function EventCard({ event }) {
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const toggleAuthorize = useDeviceStore(s => s.toggleAuthorize)
  const toggleMuteSsid = useDeviceStore(s => s.toggleMuteSsid)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)
  const toggleReviewAlert = useEventStore(s => s.toggleReviewAlert)
  const reviewedAlerts = useEventStore(s => s.reviewedAlerts)
  const selectedAlertKeys = useEventStore(s => s.selectedAlertKeys)
  const toggleSelectAlert = useEventStore(s => s.toggleSelectAlert)

  const alertKey = event.eventType === 'alert'
    ? `${event.timestamp}::${event.bssid}::${event.anomaly_type}` : null
  const isReviewed = alertKey ? reviewedAlerts.has(alertKey) : false
  const isSelected = alertKey ? selectedAlertKeys.has(alertKey) : false

  const [ctxMenu, setCtxMenu] = useState(null)
  const [editing, setEditing] = useState(false)
  const [editText, setEditText] = useState('')
  const [deleted, setDeleted] = useState(false)
  const [hovered, setHovered] = useState(false)
  const [expanded, setExpanded] = useState(false)

  const isWhitelistPrompt = event.anomaly_type === 'INFRA_WHITELIST_PROMPT'
  const style = isWhitelistPrompt
    ? TYPE_STYLES.whitelist_prompt
    : (TYPE_STYLES[event.eventType] || TYPE_STYLES.alert)

  const enterInvestigate = useUIStore(s => s.enterInvestigate)

  const handleMacClick = (mac) => {
    if (!mac) return
    selectDevice(mac)
    setSelectedMacFilter(mac)
    enterInvestigate('device', mac)
  }

  const handleContextMenu = useCallback((e) => {
    e.preventDefault()
    e.stopPropagation()
    setCtxMenu({ x: e.clientX, y: e.clientY })
  }, [])

  // --- Note actions ---
  const handleEditNote = useCallback(() => {
    setEditText(event.note || '')
    setEditing(true)
  }, [event.note])

  const handleSaveNote = useCallback(async () => {
    if (!editText.trim()) return
    const ok = await updateNote(event.id, editText)
    if (ok) setEditing(false)
  }, [event.id, editText])

  const handleDeleteNote = useCallback(async () => {
    const ok = await deleteNote(event.id)
    if (ok) setDeleted(true)
  }, [event.id])

  const handleRestoreNote = useCallback(async () => {
    const ok = await restoreNote(event.id)
    if (ok) setDeleted(false)
  }, [event.id])


  const handleMenuItems = useCallback(() => {
    return getMenuItems({
      event,
      selectDevice,
      setSelectedMacFilter,
      toggleAuthorize,
      toggleMuteSsid,
      onEdit: handleEditNote,
      onDelete: handleDeleteNote,
    })
  }, [event, selectDevice, setSelectedMacFilter, toggleAuthorize, toggleMuteSsid, handleEditNote, handleDeleteNote])

  // Deleted note — show undo bar
  if (deleted) {
    return (
      <div className="flex items-center gap-2 text-xs px-3 py-2"
           style={{ borderLeft: '3px solid var(--aegis-border)', borderBottom: '1px solid var(--aegis-border)', opacity: 0.6 }}>
        <span style={{ color: 'var(--aegis-muted)', fontStyle: 'italic' }}>Note deleted</span>
        <button onClick={handleRestoreNote}
                className="px-2 py-0.5 rounded text-[10px] font-medium"
                style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
          Undo
        </button>
      </div>
    )
  }

  return (
    <div className="flex text-xs px-3 py-2"
         style={{
           borderLeft: `3px solid ${isReviewed ? 'var(--aegis-border)' : style.border}`,
           borderBottom: '1px solid var(--aegis-border)',
           opacity: isReviewed ? 0.45 : 1,
           transition: 'opacity 0.2s ease',
         }}
         onContextMenu={handleContextMenu}
         onMouseEnter={() => setHovered(true)}
         onMouseLeave={() => setHovered(false)}>
      {/* Checkbox for multi-select */}
      {alertKey && (
        <div className="shrink-0 w-4 pt-1 flex items-start justify-center">
          <input type="checkbox" checked={isSelected}
                 onChange={(e) => { e.stopPropagation(); toggleSelectAlert(alertKey) }}
                 style={{ accentColor: 'var(--aegis-accent)', width: 12, height: 12, cursor: 'pointer' }} />
        </div>
      )}
      {/* Icon / Review toggle */}
      <div className="shrink-0 w-5 pt-0.5 text-center" style={{ color: isReviewed ? 'var(--aegis-success)' : style.border }}>
        {alertKey ? (
          <button onClick={(e) => { e.stopPropagation(); toggleReviewAlert(alertKey) }}
                  className="cursor-pointer hover:opacity-80"
                  title={isReviewed ? 'Mark as unreviewed' : 'Mark as reviewed'}
                  style={{ background: 'none', border: 'none', padding: 0, color: 'inherit', lineHeight: 1 }}>
            {isReviewed ? <IconCheck size={12} /> : style.icon}
          </button>
        ) : (
          style.icon
        )}
      </div>

      {/* Content */}
      <div className="flex-1 min-w-0 ml-1.5">
        <div className="flex items-center gap-1.5 mb-0.5">
          <span className="px-1 py-0 rounded text-[9px] font-bold uppercase"
                style={{ background: style.border, color: 'var(--aegis-on-color)' }}>
            {style.badge}
          </span>
          <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
            {formatTime(event.timestamp || event.sortTime)}
          </span>
        </div>

        {event.eventType === 'alert' && (
          <>
            <div className="flex items-center gap-1.5 cursor-pointer"
                 role="button"
                 tabIndex={0}
                 onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setExpanded(!expanded) } }}
                 onClick={() => setExpanded(!expanded)}>
              <span className="font-medium" style={{ color: SEVERITY_COLORS[event.severity] || 'var(--aegis-danger)' }}>{event.anomaly_type}</span>
              {event.severity && (
                <SeverityBadge severity={event.severity} size="xs" />
              )}
              {event.dedup_count > 1 && (
                <span className="px-1 rounded text-[9px] font-mono"
                      style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
                  {event.dedup_count}x suppressed
                </span>
              )}
              <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>{expanded ? '▴' : '▾'}</span>
            </div>
            <MacLabel mac={event.bssid} vendor={event.vendor} onClick={handleMacClick} />
            {(() => {
              // Extract SSID from event.ssid or parse from details for EVIL_TWIN alerts
              const ssid = event.ssid || (
                event.anomaly_type === 'EVIL_TWIN' && typeof event.details === 'string'
                  ? (event.details.match(/SSID\s+'([^']+)'/)?.[1] || null)
                  : null
              )
              if (!ssid) return null
              return (
                <div className="flex items-center gap-1 mt-0.5">
                  <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>SSID:</span>
                  <span className="text-[11px] font-medium" style={{ color: 'var(--aegis-accent-text)' }}>"{ssid}"</span>
                </div>
              )
            })()}
            {event.details && (
              <div className="mt-0.5" style={{ color: 'var(--aegis-muted)', wordBreak: 'break-word' }}>
                {(() => {
                  const text = typeof event.details === 'string' ? event.details : JSON.stringify(event.details)
                  if (!expanded && text.length > 120) {
                    return text.slice(0, 120) + '…'
                  }
                  return text
                })()}
              </div>
            )}
            {isWhitelistPrompt && (
              <div className="flex items-center gap-1.5 mt-1">
                <button
                  onClick={async () => {
                    const ok = await toggleAuthorize(event.bssid)
                    showToast(ok ? 'Device authorized' : 'Authorization failed', ok ? 'success' : 'error')
                  }}
                  className="px-2 py-0.5 rounded text-[10px] font-medium"
                  style={{ background: 'var(--aegis-success)', color: 'var(--aegis-on-color)' }}>
                  Whitelist as Known
                </button>
                <button
                  onClick={() => { /* dismiss — just collapse */ setExpanded(false); }}
                  className="px-2 py-0.5 rounded text-[10px] font-medium"
                  style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
                  Dismiss
                </button>
              </div>
            )}
            {expanded && (
              <div className="mt-1.5 px-2 py-1.5 rounded text-[10px]"
                   style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                <div className="flex flex-col gap-1">
                  {event.rule_id && (
                    <div><span style={{ color: 'var(--aegis-muted)' }}>Rule:</span> <span className="font-mono">{event.rule_id}</span></div>
                  )}
                  {event.description && (
                    <div><span style={{ color: 'var(--aegis-muted)' }}>Description:</span> {event.description}</div>
                  )}
                  {event.recommended_action && (
                    <div><span style={{ color: 'var(--aegis-muted)' }}>Action:</span> {event.recommended_action}</div>
                  )}
                  <div><span style={{ color: 'var(--aegis-muted)' }}>MAC:</span> <span className="font-mono">{event.bssid}</span></div>
                  {event.channel && (
                    <div><span style={{ color: 'var(--aegis-muted)' }}>Channel:</span> {event.channel}</div>
                  )}
                  {event.signal_dbm && (
                    <div><span style={{ color: 'var(--aegis-muted)' }}>Signal:</span> {event.signal_dbm} dBm</div>
                  )}
                  <div><span style={{ color: 'var(--aegis-muted)' }}>Time:</span> {(() => {
                    const ts = event.timestamp
                    if (!ts) return 'N/A'
                    // Handle both epoch seconds (number) and ISO strings
                    const d = typeof ts === 'number' ? new Date(ts > 1e12 ? ts : ts * 1000) : new Date(ts)
                    return isNaN(d.getTime()) ? String(ts) : d.toLocaleString()
                  })()}</div>
                </div>
              </div>
            )}
          </>
        )}

        {event.eventType === 'ai' && (
          <div style={{ color: 'var(--aegis-text)' }}>
            {(() => { const v = event.finding || event.text || event.details; return v ? (typeof v === 'string' ? v : JSON.stringify(v)) : JSON.stringify(event).substring(0, 120) })()}
          </div>
        )}

        {event.eventType === 'note' && (
          <NoteContent
            event={event}
            editing={editing}
            editText={editText}
            setEditText={setEditText}
            hovered={hovered}
            onEdit={handleEditNote}
            onSave={handleSaveNote}
            onCancel={() => setEditing(false)}
            onDelete={handleDeleteNote}
          />
        )}

        {event.eventType === 'p2p' && (
          <div className="flex items-center gap-1 flex-wrap">
            <MacLabel mac={event.device_a} vendor={event.vendor_a} onClick={handleMacClick} />
            <span style={{ color: 'var(--aegis-muted)' }}>⇌</span>
            <MacLabel mac={event.device_b} vendor={event.vendor_b} onClick={handleMacClick} />
            {event.action_type && (
              <span className="px-1 rounded text-[9px]" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                {event.action_type}
              </span>
            )}
            {event.duration_sec != null && (
              <span style={{ color: 'var(--aegis-muted)' }}>{event.duration_sec}s</span>
            )}
          </div>
        )}
      </div>

      {/* Context Menu */}
      {ctxMenu && (
        <ContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          onClose={() => setCtxMenu(null)}
          items={handleMenuItems()}
        />
      )}
    </div>
  )
}
