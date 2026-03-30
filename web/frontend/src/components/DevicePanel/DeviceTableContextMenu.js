import { showToast } from '../ActionToast'
import { setDeviceName, copyMac } from '../../hooks/useDeviceActions'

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
      onClick: () => { selectDevice(device.bssid); setSelectedMacFilter(device.bssid) },
    },
    {
      label: 'Hunt Mode',
      onClick: () => {
        const event = new CustomEvent('aegis-hunt-open', { detail: { mac: device.bssid } })
        window.dispatchEvent(event)
      },
    },
    {
      label: 'Filter Events by MAC',
      onClick: () => setSelectedMacFilter(device.bssid),
    },
    { divider: true },
    {
      label: isAuth ? 'Unauthorize' : 'Authorize',
      icon: isAuth ? 'x' : 'check',
      active: isAuth,
      onClick: () => {
        toggleAuthorize(device.bssid)
        showToast(isAuth ? 'Device unauthorized' : 'Device authorized')
      },
    },
    {
      label: isMuted ? 'Unmute SSID' : 'Mute SSID',
      icon: isMuted ? 'music' : 'mute',
      hidden: !hasSsid,
      onClick: () => {
        toggleMuteSsid(ssid)
        showToast(isMuted ? `Unmuted ${ssid}` : `Muted ${ssid}`)
      },
    },
    {
      label: 'Mute OUI',
      onClick: () => handleMuteOui(device.bssid),
    },
    {
      label: 'Set Name',
      icon: 'edit',
      onClick: () => {
        const name = window.prompt('Enter display name for device:', device.ssid || '')
        if (name !== null) {
          setDeviceName(device.bssid, name.trim())
        }
      },
    },
    { divider: true },
    {
      label: 'Copy MAC',
      shortcut: 'Click MAC',
      onClick: () => copyMac(device.bssid),
    },
  ]
}
