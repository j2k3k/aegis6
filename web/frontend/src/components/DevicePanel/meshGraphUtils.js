/**
 * MeshGraph constants and pure utility functions.
 * Extracted from MeshGraph.jsx for reuse by subcomponents.
 */

export const EDGE_COLORS = {
  cluster: 'var(--aegis-warning)',
  chain: 'var(--aegis-danger)',
  multi_bssid: 'var(--aegis-accent)',
  probe: 'var(--aegis-info, #60a5fa)',
}

export const EDGE_LABELS = {
  cluster: 'Cluster',
  chain: 'Chain',
  multi_bssid: 'Multi-BSSID',
  probe: 'Probe',
}

export const NODE_RADIUS = 16
export const LABEL_OFFSET = 24
export const GROUP_PAD = 30
export const MINIMAP_W = 150
export const MINIMAP_H = 100

export function buildGraph(meshStatus, wifiDevices, bleDevices) {
  const vendorMap = {}
  const ssidMap = {}
  ;(wifiDevices || []).forEach(d => {
    const k = (d.bssid || '').toLowerCase()
    if (k) { vendorMap[k] = d.vendor || ''; ssidMap[k] = d.ssid || '' }
  })
  ;(bleDevices || []).forEach(d => {
    const k = (d.mac || '').toLowerCase()
    if (k) vendorMap[k] = d.vendor || ''
  })

  const clusters = meshStatus?.fingerprint_clusters || {}
  const chains = meshStatus?.detected_chains || []
  const nodeSet = new Set()
  const edges = []

  // Cluster edges
  Object.entries(clusters).forEach(([, members]) => {
    members.forEach(m => nodeSet.add(m))
    // Star topology: connect all members to first (hub) — O(n) instead of O(n²)
    if (members.length > 1) {
      const hub = members[0]
      for (let i = 1; i < members.length; i++) {
        edges.push({ source: hub, target: members[i], type: 'cluster' })
      }
    }
  })

  // Chain edges
  chains.forEach(c => {
    const devs = typeof c === 'string' ? c.split(',').map(s => s.trim()) : (c.devices || [])
    devs.forEach(d => nodeSet.add(d))
    for (let i = 0; i < devs.length - 1; i++) {
      edges.push({ source: devs[i], target: devs[i + 1], type: 'chain' })
    }
  })

  const nodes = Array.from(nodeSet).map(id => ({
    id,
    vendor: vendorMap[id.toLowerCase()] || '',
    ssid: ssidMap[id.toLowerCase()] || '',
  }))

  // Group by SSID for visual grouping
  const groups = {}
  nodes.forEach(n => {
    const key = n.ssid || '_ungrouped'
    if (!groups[key]) groups[key] = []
    groups[key].push(n.id)
  })

  return { nodes, edges, groups }
}

export function layoutNodes(nodes, edges, width, height, savedPos) {
  const positioned = nodes.map((n, i) => ({
    ...n,
    x: savedPos[n.id]?.x ?? (width / 2 + Math.cos(i * 2.399) * (width * 0.3)),
    y: savedPos[n.id]?.y ?? (height / 2 + Math.sin(i * 2.399) * (height * 0.3)),
    vx: 0, vy: 0,
  }))

  const nodeMap = {}
  positioned.forEach(n => { nodeMap[n.id] = n })

  const hasNewNodes = positioned.some(n => !savedPos[n.id])
  if (hasNewNodes && positioned.length > 1) {
    for (let iter = 0; iter < 50; iter++) {
      // Repulsion
      for (let i = 0; i < positioned.length; i++) {
        for (let j = i + 1; j < positioned.length; j++) {
          const dx = positioned[j].x - positioned[i].x
          const dy = positioned[j].y - positioned[i].y
          const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1)
          const force = 3000 / (dist * dist)
          const fx = (dx / dist) * force
          const fy = (dy / dist) * force
          positioned[i].vx -= fx; positioned[i].vy -= fy
          positioned[j].vx += fx; positioned[j].vy += fy
        }
      }
      // Edge attraction
      edges.forEach(e => {
        const s = nodeMap[e.source]
        const t = nodeMap[e.target]
        if (!s || !t) return
        const dx = t.x - s.x
        const dy = t.y - s.y
        const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1)
        const force = (dist - 100) * 0.04
        const fx = (dx / dist) * force
        const fy = (dy / dist) * force
        s.vx += fx; s.vy += fy
        t.vx -= fx; t.vy -= fy
      })
      // Centering
      positioned.forEach(n => {
        n.vx += (width / 2 - n.x) * 0.008
        n.vy += (height / 2 - n.y) * 0.008
        n.x += n.vx * 0.3
        n.y += n.vy * 0.3
        n.vx *= 0.75
        n.vy *= 0.75
        n.x = Math.max(50, Math.min(width - 50, n.x))
        n.y = Math.max(40, Math.min(height - 40, n.y))
      })
    }
  }

  return positioned
}
