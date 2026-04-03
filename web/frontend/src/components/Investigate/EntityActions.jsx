import { useDeviceStore } from '../../stores/deviceStore'
import { useUIStore } from '../../stores/uiStore'
import { useHuntStore } from '../../stores/huntStore'
import { showToast } from '../ActionToast'
import { setDeviceName, copyMac } from '../../hooks/useDeviceActions'
import { useState } from 'react'

/**
 * Action bar for the investigated entity: authorize, mute, name, copy, hunt.
 */
export function EntityActions({ target }) {
  const detail = useDeviceStore(s => s.selectedDetail)
  const authorizedBssids = useDeviceStore(s => s.authorizedBssids)
  const mutedSsids = useDeviceStore(s => s.mutedSsids)
  const toggleAuthorize = useDeviceStore(s => s.toggleAuthorize)
  const toggleMuteSsid = useDeviceStore(s => s.toggleMuteSsid)
  const enterHunt = useUIStore(s => s.enterHunt)
  const [nameInput, setNameInput] = useState('')
  const [showNameInput, setShowNameInput] = useState(false)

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

  return (
    <div className="flex items-center gap-2 px-4 py-2 border-b"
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

      <div className="flex-1" />

      <button
        className="px-3 py-1.5 rounded text-xs font-bold"
        style={{ background: 'var(--aegis-accent-bg)', color: 'var(--aegis-on-color)' }}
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
      className="px-2 py-1 rounded text-[11px]"
      style={{
        background: active ? 'var(--aegis-accent)20' : 'transparent',
        border: '1px solid var(--aegis-border)',
        color: active ? 'var(--aegis-accent-text)' : 'var(--aegis-muted)',
      }}
      onClick={onClick}
    >
      {children}
    </button>
  )
}
