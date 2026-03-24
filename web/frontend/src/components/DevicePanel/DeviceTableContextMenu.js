import { showToast } from '../ActionToast'

export function getContextMenuItems({
  device,
  selectDevice,
  setSelectedMacFilter,
  toggleAuthorize,
  toggleMuteSsid,
  handleMuteOui,
}) {
  const isAuth = device.authorized
  const ssid = device.ssid
  const hasSsid = ssid && ssid !== '<hidden>'
  const isMuted = device.isMuted

  return [
    {
      label: 'View Detail',
      icon: '◎',
      onClick: () => { selectDevice(device.bssid); setSelectedMacFilter(device.bssid) },
    },
    {
      label: 'Hunt Mode',
      icon: '⊕',
      onClick: () => {
        const event = new CustomEvent('aegis-hunt-open', { detail: { mac: device.bssid } })
        window.dispatchEvent(event)
      },
    },
    {
      label: 'Filter Events by MAC',
      icon: '⊳',
      onClick: () => setSelectedMacFilter(device.bssid),
    },
    { divider: true },
    {
      label: isAuth ? 'Unauthorize' : 'Authorize',
      icon: isAuth ? '✕' : '✓',
      active: isAuth,
      onClick: () => {
        toggleAuthorize(device.bssid)
        showToast(isAuth ? 'Device unauthorized' : 'Device authorized')
      },
    },
    {
      label: isMuted ? 'Unmute SSID' : 'Mute SSID',
      icon: isMuted ? '♪' : '♩',
      hidden: !hasSsid,
      onClick: () => {
        toggleMuteSsid(ssid)
        showToast(isMuted ? `Unmuted ${ssid}` : `Muted ${ssid}`)
      },
    },
    {
      label: 'Mute OUI',
      icon: 'Ø',
      onClick: () => handleMuteOui(device.bssid),
    },
    {
      label: 'Set Name',
      icon: '✎',
      onClick: () => {
        const name = window.prompt('Enter display name for device:', device.ssid || '')
        if (name !== null) {
          fetch('/api/devices/name', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ bssid: device.bssid, name: name.trim() }),
          }).then(r => { if (r.ok) showToast('Device named') }).catch(() => showToast('Failed', 'error'))
        }
      },
    },
    { divider: true },
    {
      label: 'Copy MAC',
      icon: '⎘',
      shortcut: 'Click MAC',
      onClick: () => {
        navigator.clipboard?.writeText(device.bssid)
        showToast('MAC copied')
      },
    },
  ]
}
