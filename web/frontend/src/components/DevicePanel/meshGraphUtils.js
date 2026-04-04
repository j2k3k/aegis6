/**
 * MeshGraph constants and pure utility functions.
 * Extracted from MeshGraph.jsx for reuse by subcomponents.
 */

export const EDGE_COLORS = {
  cluster: 'var(--aegis-warning)',
  chain: 'var(--aegis-danger)',
  multi_bssid: 'var(--aegis-accent)',
  probe: 'var(--aegis-info)',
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
  const authorizedMap = {}
  ;(wifiDevices || []).forEach(d => {
    const k = (d.bssid || '').toLowerCase()
    if (k) {
      vendorMap[k] = d.vendor || ''
      ssidMap[k] = d.ssid || ''
      if (d.authorized) authorizedMap[k] = true
    }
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
    authorized: !!authorizedMap[id.toLowerCase()],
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

export function layoutNodes(nodes, edges, width, height, savedPos, groups) {
  const MIN_DIST = NODE_RADIUS * 4          // minimum spacing between nodes (was 3)
  const REPULSION = 12000                    // repulsion constant (was 8000)
  const CLOSE_REPULSION_MULT = 8             // extra push when closer than MIN_DIST (was 5)
  const EDGE_REST = 140                      // ideal edge length (was 100)
  const EDGE_STIFFNESS = 0.03               // edge spring constant (was 0.04)
  const CENTERING = 0.002                    // centering force (was 0.003)
  const DAMPING = 0.72                       // velocity damping per iteration
  const STEP = 0.3                           // position integration step
  const ITERATIONS = 180                     // simulation iterations (was 120)
  const MARGIN_X = 60
  const MARGIN_Y = 50

  // Group-aware initial placement: cluster SSID groups together
  const groupKeys = groups ? Object.keys(groups) : []
  const groupIndex = {}
  if (groups) {
    groupKeys.forEach((key, gi) => {
      ;(groups[key] || []).forEach(id => { groupIndex[id] = gi })
    })
  }

  const positioned = nodes.map((n, i) => {
    if (savedPos[n.id]) {
      return { ...n, x: savedPos[n.id].x, y: savedPos[n.id].y, vx: 0, vy: 0 }
    }
    // Place new nodes by group cluster, not a uniform spiral
    const gi = groupIndex[n.id] ?? i
    const groupCount = Math.max(groupKeys.length, 1)
    const groupAngle = (gi / groupCount) * Math.PI * 2
    const groupRadius = Math.min(width, height) * 0.30  // was 0.25
    // Offset within group to avoid stacking
    const memberIndex = groups ? (groups[groupKeys[gi]] || []).indexOf(n.id) : i
    const memberOffset = memberIndex * 0.618 * Math.PI * 2  // golden angle spread
    const memberRadius = NODE_RADIUS * 4  // was 3
    return {
      ...n,
      x: width / 2 + Math.cos(groupAngle) * groupRadius + Math.cos(memberOffset) * memberRadius,
      y: height / 2 + Math.sin(groupAngle) * groupRadius + Math.sin(memberOffset) * memberRadius,
      vx: 0, vy: 0,
    }
  })

  const nodeMap = {}
  positioned.forEach(n => { nodeMap[n.id] = n })

  const hasNewNodes = positioned.some(n => !savedPos[n.id])
  if (hasNewNodes && positioned.length > 1) {
    for (let iter = 0; iter < ITERATIONS; iter++) {
      // Repulsion (all pairs)
      for (let i = 0; i < positioned.length; i++) {
        for (let j = i + 1; j < positioned.length; j++) {
          const dx = positioned[j].x - positioned[i].x
          const dy = positioned[j].y - positioned[i].y
          const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1)
          let force = REPULSION / (dist * dist)
          // Extra repulsion when too close
          if (dist < MIN_DIST) force *= CLOSE_REPULSION_MULT
          const fx = (dx / dist) * force
          const fy = (dy / dist) * force
          positioned[i].vx -= fx; positioned[i].vy -= fy
          positioned[j].vx += fx; positioned[j].vy += fy
        }
      }
      // Edge attraction (spring)
      edges.forEach(e => {
        const s = nodeMap[e.source]
        const t = nodeMap[e.target]
        if (!s || !t) return
        const dx = t.x - s.x
        const dy = t.y - s.y
        const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1)
        const force = (dist - EDGE_REST) * EDGE_STIFFNESS
        const fx = (dx / dist) * force
        const fy = (dy / dist) * force
        s.vx += fx; s.vy += fy
        t.vx -= fx; t.vy -= fy
      })
      // Centering + integration + clamping
      positioned.forEach(n => {
        n.vx += (width / 2 - n.x) * CENTERING
        n.vy += (height / 2 - n.y) * CENTERING
        n.x += n.vx * STEP
        n.y += n.vy * STEP
        n.vx *= DAMPING
        n.vy *= DAMPING
        n.x = Math.max(MARGIN_X, Math.min(width - MARGIN_X, n.x))
        n.y = Math.max(MARGIN_Y, Math.min(height - MARGIN_Y, n.y))
      })
    }

    // Post-simulation collision pass: enforce minimum distance between all pairs
    const minSep = NODE_RADIUS * 3.5  // was 2.5
    for (let pass = 0; pass < 5; pass++) {  // was 3 passes
      for (let i = 0; i < positioned.length; i++) {
        for (let j = i + 1; j < positioned.length; j++) {
          const dx = positioned[j].x - positioned[i].x
          const dy = positioned[j].y - positioned[i].y
          const dist = Math.sqrt(dx * dx + dy * dy)
          if (dist < minSep) {
            if (dist === 0) {
              // Coincident nodes — nudge apart with small random offset
              const angle = Math.random() * Math.PI * 2
              positioned[j].x += Math.cos(angle) * minSep
              positioned[j].y += Math.sin(angle) * minSep
            } else {
              const overlap = (minSep - dist) / 2
              const nx = dx / dist
              const ny = dy / dist
              positioned[i].x -= nx * overlap
              positioned[i].y -= ny * overlap
              positioned[j].x += nx * overlap
              positioned[j].y += ny * overlap
            }
          }
        }
      }
    }
  }

  return positioned
}
