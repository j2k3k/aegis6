import { apiFetch } from '../../hooks/useApi'
import { showToast } from '../ActionToast'

export function getAlertMenuItems({ event, selectDevice, setSelectedMacFilter, toggleAuthorize, toggleMuteSsid }) {
  const bssid = event.bssid
  return [
    { label: 'View Device', icon: '◎', onClick: () => { selectDevice(bssid); setSelectedMacFilter(bssid) }, disabled: !bssid },
    { label: 'Filter by MAC', icon: '⊳', onClick: () => setSelectedMacFilter(bssid), disabled: !bssid },
    { divider: true },
    { label: 'Authorize Device', icon: '✓', onClick: async () => {
      const ok = await toggleAuthorize(bssid)
      showToast(ok ? 'Device authorized' : 'Authorization failed', ok ? 'success' : 'error')
    }, disabled: !bssid },
    { label: 'Mute SSID', icon: '♩', onClick: async () => {
      const ssid = event.ssid || event.details?.match?.(/SSID[:\s]+(\S+)/)?.[1]
      if (!ssid) { showToast('No SSID to mute', 'warning'); return }
      const ok = await toggleMuteSsid(ssid)
      showToast(ok ? `Muted ${ssid}` : 'Mute failed', ok ? 'success' : 'error')
    }},
    { label: 'Resolve Alert', icon: '✓', onClick: async () => {
      const id = event.alert_id || event.id
      if (!id) { showToast('No alert ID', 'warning'); return }
      const result = await apiFetch(`/api/alerts/live/${id}/resolve`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ resolution: 'operator_resolved' }),
      }, { retries: 1 })
      showToast(result !== null ? 'Alert resolved' : 'Could not resolve', result !== null ? 'success' : 'error')
    }},
    { label: 'Copy MAC', icon: '⎘', onClick: () => { navigator.clipboard?.writeText(bssid); showToast('MAC copied') }, disabled: !bssid },
  ]
}

export function getNoteMenuItems({ onEdit, onDelete, noteText }) {
  return [
    { label: 'Edit Note', icon: '✎', onClick: onEdit },
    { label: 'Delete Note', icon: '✕', danger: true, onClick: onDelete },
    { divider: true },
    { label: 'Copy Text', icon: '⎘', onClick: () => { navigator.clipboard?.writeText(noteText); showToast('Copied') } },
  ]
}

export function getMenuItems({ event, selectDevice, setSelectedMacFilter, toggleAuthorize, toggleMuteSsid, onEdit, onDelete }) {
  if (event.eventType === 'alert') {
    return getAlertMenuItems({ event, selectDevice, setSelectedMacFilter, toggleAuthorize, toggleMuteSsid })
  }
  if (event.eventType === 'note') {
    return getNoteMenuItems({ onEdit, onDelete, noteText: event.note })
  }
  return [
    { label: 'Copy Details', icon: '⎘', onClick: () => {
      const text = event.finding || event.note || event.details || JSON.stringify(event)
      navigator.clipboard?.writeText(text)
      showToast('Copied')
    }},
  ]
}
