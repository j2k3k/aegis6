import { showToast } from '../ActionToast'
import { setDeviceName, copyMac } from '../../hooks/useDeviceActions'
import { useHuntStore } from '../../stores/huntStore'
import { useUIStore } from '../../stores/uiStore'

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
        useHuntStore.getState().setMac(device.bssid)
        useUIStore.getState().enterHunt(device.bssid)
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
      onClick: async () => {
        const ok = await toggleAuthorize(device.bssid)
        showToast(ok ? (isAuth ? 'Device unauthorized' : 'Device authorized') : 'Authorization failed', ok ? 'success' : 'error')
      },
    },
    {
      label: isMuted ? 'Unmute SSID' : 'Mute SSID',
      icon: isMuted ? 'music' : 'mute',
      hidden: !hasSsid,
      onClick: async () => {
        const ok = await toggleMuteSsid(ssid)
        showToast(ok ? (isMuted ? `Unmuted ${ssid}` : `Muted ${ssid}`) : 'Mute failed', ok ? 'success' : 'error')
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
