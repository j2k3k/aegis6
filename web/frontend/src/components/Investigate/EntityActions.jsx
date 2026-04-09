import { useDeviceStore } from '../../stores/deviceStore'
import { useUIStore } from '../../stores/uiStore'
import { useEventStore } from '../../stores/eventStore'
import { useHuntStore } from '../../stores/huntStore'
import { showToast } from '../ActionToast'
import { setDeviceName, copyMac } from '../../hooks/useDeviceActions'
import { addItemToInvestigation } from '../../hooks/useInvestigationActions'
import { useState } from 'react'

/**
 * Action bar for the investigated entity: authorize, mute, name, copy, hunt, add to investigation.
 */
export function EntityActions({ target }) {
  const detail = useDeviceStore(s => s.selectedDetail)
  const authorizedBssids = useDeviceStore(s => s.authorizedBssids)
  const mutedSsids = useDeviceStore(s => s.mutedSsids)
  const toggleAuthorize = useDeviceStore(s => s.toggleAuthorize)
  const toggleMuteSsid = useDeviceStore(s => s.toggleMuteSsid)
  const enterHunt = useUIStore(s => s.enterHunt)
  const investigations = useEventStore(s => s.investigations)
  const [nameInput, setNameInput] = useState('')
  const [showNameInput, setShowNameInput] = useState(false)
  const [showInvPicker, setShowInvPicker] = useState(false)
  const [addingToInv, setAddingToInv] = useState(false)

  if (!detail) return null

  const mac = target?.id
  if (!mac) return null
  const isAuthorized = authorizedBssids.has(mac?.toUpperCase()) || detail.is_authorized
  const ssid = detail.ssid || detail.last_ssid || ''
  const isMuted = ssid ? mutedSsids.has(ssid) : false

  const handleAuthorize = async () => {
    const ok = await toggleAuthorize(mac)
    showToast(ok ? (isAuthorized ? 'Unauthorized' : 'Authorized') : 'Failed', ok ? 'success' : 'error')
  }

  const handleMute = async () => {
    if (!ssid) return
    const ok = await toggleMuteSsid(ssid)
    showToast(ok ? (isMuted ? `Unmuted ${ssid}` : `Muted ${ssid}`) : 'Failed', ok ? 'success' : 'error')
  }

  const handleName = async () => {
    const ok = await setDeviceName(mac, nameInput)
    if (ok) { setShowNameInput(false); setNameInput('') }
  }

  const handleAddToInvestigation = async (invId) => {
    setAddingToInv(true)
    const label = detail.custom_name || detail.vendor || mac
    await addItemToInvestigation(invId, {
      item_type: 'device',
      item_id: mac,
      item_label: label,
      gather_correlations: true,
    })
    setAddingToInv(false)
    setShowInvPicker(false)
  }

  // Open investigations for the picker
  const openInvestigations = investigations.filter(i => i.status !== 'closed')

  return (
    <div className="flex items-center gap-2 px-4 py-2 border-b flex-wrap"
         style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg2)' }}>
      <ActionBtn onClick={handleAuthorize} active={isAuthorized}>
        {isAuthorized ? 'Unauthorized' : 'Authorize'}
      </ActionBtn>

      {ssid && (
        <ActionBtn onClick={handleMute} active={isMuted}>
          {isMuted ? 'Unmute' : 'Mute'}
        </ActionBtn>
      )}

      {showNameInput ? (
        <div className="flex items-center gap-1">
          <input
            aria-label="Device name"
            className="px-2 py-1 rounded text-xs"
            style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-text)' }}
            placeholder="Device name"
            value={nameInput}
            onChange={e => setNameInput(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && handleName()}
            autoFocus
          />
          <ActionBtn onClick={handleName}>Save</ActionBtn>
          <ActionBtn onClick={() => setShowNameInput(false)}>Cancel</ActionBtn>
        </div>
      ) : (
        <ActionBtn onClick={() => setShowNameInput(true)}>Name</ActionBtn>
      )}

      <ActionBtn onClick={() => copyMac(mac)}>Copy MAC</ActionBtn>

      {/* Add to Investigation */}
      <div className="relative">
        <ActionBtn onClick={() => setShowInvPicker(!showInvPicker)}>
          {addingToInv ? '...' : '+ Investigation'}
        </ActionBtn>
        {showInvPicker && (
          <div className="absolute top-full left-0 mt-1 z-50 rounded border"
            style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', minWidth: 200 }}>
            {openInvestigations.length === 0 ? (
              <div className="px-3 py-2 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                No open investigations. Create one in Dashboard → Investigations.
              </div>
            ) : (
              openInvestigations.map(inv => (
                <button key={inv.id}
                  onClick={() => handleAddToInvestigation(inv.id)}
                  className="w-full text-left px-3 py-2 text-xs border-b"
                  style={{ borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)', background: 'transparent', cursor: 'pointer' }}
                  onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg2)'}
                  onMouseLeave={e => e.currentTarget.style.background = 'transparent'}>
                  <div className="font-medium">{inv.title}</div>
                  <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                    {inv.status === 'in_progress' ? 'In Progress' : inv.status === 'open' ? 'Open' : inv.status} · {inv.item_count || 0} items
                  </div>
                </button>
              ))
            )}
          </div>
        )}
      </div>

      <div className="flex-1" />

      <button
        className="px-3 py-1.5 rounded text-xs font-bold btn-hover-glow"
        style={{ background: 'var(--aegis-accent-bg)', color: 'var(--aegis-on-color)', cursor: 'pointer' }}
        onClick={() => { useHuntStore.getState().setMac(mac); enterHunt(mac) }}
      >
        Hunt This Device
      </button>
    </div>
  )
}

function ActionBtn({ onClick, active, children }) {
  return (
    <button
      className="px-2 py-1 rounded text-[11px] btn-hover-glow"
      style={{
        background: active ? 'var(--aegis-accent)20' : 'transparent',
        border: '1px solid var(--aegis-border)',
        color: active ? 'var(--aegis-accent-text)' : 'var(--aegis-muted)',
        cursor: 'pointer',
      }}
      onClick={onClick}
    >
      {children}
    </button>
  )
}
