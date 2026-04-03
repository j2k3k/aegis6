/**
 * Pure filter functions for scoping global datasets to a single entity.
 * No side effects, no store mutations. Just filter and return.
 */

export function filterChainsByMac(chainsData, mac) {
  if (!mac) return []
  const chains = chainsData?.chains ?? []
  return chains.filter(c => c.target_bssid === mac || c.bssid === mac)
}

export function filterLinksByMac(xprotoData, mac) {
  if (!mac) return []
  const links = xprotoData?.links ?? []
  const upper = mac.toUpperCase()
  return links.filter(l =>
    l.wifi_mac?.toUpperCase() === upper || l.ble_mac?.toUpperCase() === upper
  )
}

export function filterClustersByMac(bleData, mac) {
  if (!mac) return []
  const clusters = bleData?.clusters ?? []
  const upper = mac.toUpperCase()
  return clusters.filter(c =>
    (c.macs ?? []).some(m => m.toUpperCase() === upper)
  )
}

export function filterRotationsByMac(probeData, mac) {
  if (!mac) return []
  const rotations = probeData?.rotations ?? []
  const upper = mac.toUpperCase()
  return rotations.filter(r =>
    r.old_mac?.toUpperCase() === upper || r.new_mac?.toUpperCase() === upper
  )
}

export function filterAlertsByMac(alerts, mac) {
  if (!mac) return []
  const upper = mac.toUpperCase()
  return alerts.filter(a => a.bssid?.toUpperCase() === upper)
}
