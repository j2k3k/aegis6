/**
 * Resolve a MAC address to a human-readable label using the device history.
 *
 * Returns: { mac, short, vendor, name, ssid, label }
 * - label is the best human-readable string: name > ssid > vendor > short MAC
 */
export function resolveLabel(mac, deviceHistory) {
  if (!mac) return { mac: '', short: '', vendor: null, name: null, ssid: null, label: '?' }

  const upper = mac.toUpperCase()
  const short = upper.length >= 8 ? upper.slice(-8) : upper
  const device = deviceHistory[upper]

  if (!device) {
    return { mac: upper, short, vendor: null, name: null, ssid: null, label: short }
  }

  const vendor = device.vendor && device.vendor !== 'Unknown' ? device.vendor : null
  const name = device.custom_name || null
  const ssid = device.ssid && device.ssid !== '<hidden>' ? device.ssid : null
  const label = name || ssid || vendor || short

  return { mac: upper, short, vendor, name, ssid, label }
}
