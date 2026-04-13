/**
 * Shared device action hooks — eliminates duplicate OUI mute, row click,
 * and copy-MAC logic across DeviceTable, DeviceHistoryTable, DeviceDetail,
 * and DeviceTableContextMenu.
 */
import { useCallback } from 'react'
import { apiFetch } from './useApi'
import { useDeviceStore } from '../stores/deviceStore'
import { useEventStore } from '../stores/eventStore'
import { useUIStore } from '../stores/uiStore'
import { showToast } from '../components/ActionToast'

/**
 * Mute an OUI prefix via the API.
 * @param {string} bssid - Device MAC address.
 * @returns {Promise<boolean>} True if successful.
 */
export async function muteOui(bssid) {
  const prefix = bssid.replace(/[:-]/g, '').substring(0, 6)
  const result = await apiFetch('/api/oui/mute', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ prefix }),
  }, { retries: 1, confirm: true, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return false
  }
  if (result !== null) {
    showToast('OUI muted')
    return true
  }
  showToast('Failed to mute OUI', 'error')
  return false
}

/**
 * Set a custom name for a device.
 * @param {string} bssid - Device MAC address.
 * @param {string} name - Custom device name.
 * @returns {Promise<boolean>} True if successful.
 */
export async function setDeviceName(bssid, name) {
  const result = await apiFetch('/api/device_names', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mac: bssid, name }),
  }, { retries: 1, confirm: true, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return false
  }
  if (result !== null) {
    showToast('Device named')
    // Re-fetch device detail so header/UI updates with the new name
    useDeviceStore.getState().selectDevice(bssid)
    return true
  }
  showToast('Failed to set device name', 'error')
  return false
}

/**
 * Copy a MAC address to the clipboard with toast feedback.
 * @param {string} mac - MAC address to copy.
 * @param {Event} [e] - Optional event to stop propagation.
 * @returns {void}
 */
export function copyMac(mac, e) {
  if (e) e.stopPropagation()
  navigator.clipboard?.writeText(mac)
  showToast('MAC copied')
}

/**
 * Hook: toggle-select a device row (select + set MAC filter, or deselect).
 * @returns {Function} Click handler for device row.
 */
export function useDeviceRowClick() {
  const selectedBssid = useDeviceStore(s => s.selectedBssid)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)
  const enterInvestigate = useUIStore(s => s.enterInvestigate)

  return useCallback((bssid) => {
    if (selectedBssid === bssid) {
      selectDevice(null)
      setSelectedMacFilter(null)
    } else {
      selectDevice(bssid)
      setSelectedMacFilter(bssid)
      enterInvestigate('device', bssid)
    }
  }, [selectedBssid, selectDevice, setSelectedMacFilter, enterInvestigate])
}
