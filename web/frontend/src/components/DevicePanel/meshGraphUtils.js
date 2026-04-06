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

// SVG dash patterns per edge type for accessibility (not just color)
export const EDGE_DASH = {
  cluster: 'none',           // solid
  chain: '6 3',              // dashed
  multi_bssid: '2 2',        // dotted
  probe: '8 3 2 3',          // dash-dot
}

// Risk level → color mapping
export const RISK_COLORS = {
  critical: '#ef4444', // red
  high:     '#f97316', // orange
  elevated: '#eab308', // yellow
  watch:    '#3b82f6', // blue
  normal:   '#6b7280', // gray
}

// Dynamic node radius: base + risk bonus
export const NODE_RADIUS_BASE = 12
export const NODE_RADIUS_MAX = 28

export function nodeRadius(riskScore) {
  if (!riskScore || riskScore <= 0) return NODE_RADIUS_BASE
  // Scale from 12 (score 0) to 28 (score 100)
  return NODE_RADIUS_BASE + (NODE_RADIUS_MAX - NODE_RADIUS_BASE) * Math.min(riskScore, 100) / 100
}

// Keep NODE_RADIUS export for backward compat (minimap, collision, etc.)
export const NODE_RADIUS = 16
export const LABEL_OFFSET = 24
export const GROUP_PAD = 30

// ── SSID color palette ────────────────────────────────────────
// 16 distinct hues for SSID ring coloring, deterministically assigned
const SSID_PALETTE = [
  '#38bdf8', // sky
  '#a78bfa', // violet
  '#fb923c', // orange
  '#4ade80', // green
  '#f472b6', // pink
  '#facc15', // yellow
  '#2dd4bf', // teal
  '#c084fc', // purple
  '#f87171', // red
  '#818cf8', // indigo
  '#34d399', // emerald
  '#fbbf24', // amber
  '#22d3ee', // cyan
  '#e879f9', // fuchsia
  '#a3e635', // lime
  '#fb7185', // rose
]

const _ssidColorCache = {}

/** Get a stable, deterministic color for an SSID string. */
export function ssidColor(ssid) {
  if (!ssid) return null
  if (_ssidColorCache[ssid]) return _ssidColorCache[ssid]
  // Simple hash → palette index
  let h = 0
  for (let i = 0; i < ssid.length; i++) h = ((h << 5) - h + ssid.charCodeAt(i)) | 0
  const color = SSID_PALETTE[Math.abs(h) % SSID_PALETTE.length]
  _ssidColorCache[ssid] = color
  return color
}
export const MINIMAP_W = 150
export const MINIMAP_H = 100

/**
 * Build the graph structure with risk + alert data merged into each node.
 * @param {Object} meshStatus - from SSE mesh_status
 * @param {Array} wifiDevices - from deviceStore
 * @param {Array} bleDevices - from deviceStore
 * @param {Array} riskScores - from deviceStore [{bssid, score, level, factors}]
 * @param {Array} alerts - from eventStore [{bssid, severity, ...}]
 */
export function buildGraph(meshStatus, wifiDevices, bleDevices, riskScores = [], alerts = []) {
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

  // Build risk lookup: bssid (uppercase) → {score, level, factors}
  const riskMap = {}
  ;(riskScores || []).forEach(r => {
    const k = r.bssid?.toUpperCase()
    if (k) riskMap[k] = r
  })

  // Build alert count lookup: bssid (uppercase) → count of unresolved alerts
  const alertMap = {}
  ;(alerts || []).forEach(a => {
    const k = (a.bssid || '').toUpperCase()
    if (k) alertMap[k] = (alertMap[k] || 0) + 1
  })

  const clusters = meshStatus?.fingerprint_clusters || {}
  const chains = meshStatus?.detected_chains || []
  const gatewayScores = meshStatus?.gateway_scores || {}
  const nodeSet = new Set()
  const edges = []

  // Cluster edges — fingerprint clusters get fixed 0.7 confidence
  Object.entries(clusters).forEach(([, members]) => {
    members.forEach(m => nodeSet.add(m))
    // Star topology: connect all members to first (hub) — O(n) instead of O(n²)
    if (members.length > 1) {
      const hub = members[0]
      for (let i = 1; i < members.length; i++) {
        edges.push({ source: hub, target: members[i], type: 'cluster', confidence: 0.7 })
      }
    }
  })

  // Chain edges — carry confidence from correlation_score
  chains.forEach(c => {
    const devs = typeof c === 'string' ? c.split(',').map(s => s.trim()) : (c.devices || [])
    const corr = c.correlation_score ?? 0
    devs.forEach(d => nodeSet.add(d))
    for (let i = 0; i < devs.length - 1; i++) {
      edges.push({ source: devs[i], target: devs[i + 1], type: 'chain', confidence: corr })
    }
  })

  const nodes = Array.from(nodeSet).map(id => {
    const risk = riskMap[id.toUpperCase()] || riskMap[id.toLowerCase()] || null
    const alertCount = alertMap[id.toUpperCase()] || alertMap[id.toLowerCase()] || 0
    const gw = gatewayScores[id] ?? gatewayScores[id.toUpperCase()] ?? gatewayScores[id.toLowerCase()] ?? 0
    return {
      id,
      vendor: vendorMap[id.toLowerCase()] || '',
      ssid: ssidMap[id.toLowerCase()] || '',
      authorized: !!authorizedMap[id.toLowerCase()],
      riskScore: risk?.score ?? 0,
      riskLevel: risk?.level ?? 'normal',
      riskFactors: risk?.factors || [],
      alertCount,
      gatewayScore: gw,
    }
  })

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
  const MIN_DIST = NODE_RADIUS * 4          // minimum spacing between nodes
  const REPULSION = 12000                    // repulsion constant
  const CLOSE_REPULSION_MULT = 8             // extra push when closer than MIN_DIST
  const EDGE_REST = 140                      // ideal edge length
  const EDGE_STIFFNESS = 0.03               // edge spring constant
  const CENTERING = 0.002                    // centering force
  const DAMPING = 0.72                       // velocity damping per iteration
  const STEP = 0.3                           // position integration step
  const ITERATIONS = 180                     // simulation iterations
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
    const groupRadius = Math.min(width, height) * 0.30
    // Offset within group to avoid stacking
    const memberIndex = groups ? (groups[groupKeys[gi]] || []).indexOf(n.id) : i
    const memberOffset = memberIndex * 0.618 * Math.PI * 2  // golden angle spread
    const memberRadius = NODE_RADIUS * 4
    return {
      ...n,
      x: width / 2 + Math.cos(groupAngle) * groupRadius + Math.cos(memberOffset) * memberRadius,
      y: height / 2 + Math.sin(groupAngle) * groupRadius + Math.sin(memberOffset) * memberRadius,
      vx: 0, vy: 0,
    }
  })

  const nodeMap = {}
  positioned.forEach(n => { nodeMap[n.id] = n })

  // Build SSID → member node list for gravity wells
  const SKIP_SSIDS = new Set(['_ungrouped', 'HIDDEN', '<HIDDEN>', ''])
  const ssidMembers = {} // ssid → [node refs]
  if (groups) {
    Object.entries(groups).forEach(([ssid, ids]) => {
      if (SKIP_SSIDS.has(ssid) || /^hidden$/i.test(ssid) || ssid.startsWith('<')) return
      const members = ids.map(id => nodeMap[id]).filter(Boolean)
      if (members.length >= 2) ssidMembers[ssid] = members
    })
  }
  const GROUP_GRAVITY = 0.012  // pull toward SSID centroid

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
      // SSID gravity wells — pull each node toward its SSID group centroid
      Object.values(ssidMembers).forEach(members => {
        let cx = 0, cy = 0
        members.forEach(m => { cx += m.x; cy += m.y })
        cx /= members.length; cy /= members.length
        members.forEach(m => {
          m.vx += (cx - m.x) * GROUP_GRAVITY
          m.vy += (cy - m.y) * GROUP_GRAVITY
        })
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
    const minSep = NODE_RADIUS * 3.5
    for (let pass = 0; pass < 5; pass++) {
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
