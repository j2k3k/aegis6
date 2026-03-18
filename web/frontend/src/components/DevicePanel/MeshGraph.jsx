import { useRef, useEffect } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'

export function MeshGraph() {
  const svgRef = useRef(null)
  const meshStatus = useDeviceStore(s => s.meshStatus)
  const selectDevice = useDeviceStore(s => s.selectDevice)

  useEffect(() => {
    if (!svgRef.current || !meshStatus) return

    const svg = svgRef.current
    const width = svg.clientWidth || 400
    const height = svg.clientHeight || 200

    // Build nodes and edges from cluster data
    const clusters = meshStatus.fingerprint_clusters || {}
    const chains = meshStatus.detected_chains || []
    const nodeSet = new Set()
    const edges = []

    // Clusters → edges
    Object.entries(clusters).forEach(([key, members]) => {
      members.forEach(m => nodeSet.add(m))
      for (let i = 0; i < members.length; i++) {
        for (let j = i + 1; j < members.length; j++) {
          edges.push({ source: members[i], target: members[j], type: 'cluster' })
        }
      }
    })

    // Chains → edges
    chains.forEach(c => {
      const devs = typeof c === 'string' ? c.split(',').map(s => s.trim()) : (c.devices || [])
      devs.forEach(d => nodeSet.add(d))
      for (let i = 0; i < devs.length - 1; i++) {
        edges.push({ source: devs[i], target: devs[i + 1], type: 'chain' })
      }
    })

    const nodes = Array.from(nodeSet).map((id, i) => ({
      id,
      x: width / 2 + Math.cos(i * 2.4) * (width * 0.3),
      y: height / 2 + Math.sin(i * 2.4) * (height * 0.3),
      vx: 0, vy: 0,
    }))

    if (nodes.length === 0) {
      svg.innerHTML = `<text x="${width/2}" y="${height/2}" text-anchor="middle" fill="var(--aegis-muted)" font-size="11">No mesh relationships detected</text>`
      return
    }

    const nodeMap = {}
    nodes.forEach(n => { nodeMap[n.id] = n })

    // Simple force simulation (20 iterations)
    for (let iter = 0; iter < 30; iter++) {
      // Repulsion
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const dx = nodes[j].x - nodes[i].x
          const dy = nodes[j].y - nodes[i].y
          const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1)
          const force = 2000 / (dist * dist)
          const fx = (dx / dist) * force
          const fy = (dy / dist) * force
          nodes[i].vx -= fx; nodes[i].vy -= fy
          nodes[j].vx += fx; nodes[j].vy += fy
        }
      }
      // Attraction (edges)
      edges.forEach(e => {
        const s = nodeMap[e.source]
        const t = nodeMap[e.target]
        if (!s || !t) return
        const dx = t.x - s.x
        const dy = t.y - s.y
        const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1)
        const force = (dist - 80) * 0.05
        const fx = (dx / dist) * force
        const fy = (dy / dist) * force
        s.vx += fx; s.vy += fy
        t.vx -= fx; t.vy -= fy
      })
      // Center gravity
      nodes.forEach(n => {
        n.vx += (width / 2 - n.x) * 0.01
        n.vy += (height / 2 - n.y) * 0.01
        n.x += n.vx * 0.3
        n.y += n.vy * 0.3
        n.vx *= 0.8
        n.vy *= 0.8
        n.x = Math.max(30, Math.min(width - 30, n.x))
        n.y = Math.max(20, Math.min(height - 20, n.y))
      })
    }

    // Render
    let html = ''
    edges.forEach(e => {
      const s = nodeMap[e.source]
      const t = nodeMap[e.target]
      if (!s || !t) return
      const color = e.type === 'chain' ? 'var(--aegis-danger)' : 'var(--aegis-warning)'
      html += `<line x1="${s.x}" y1="${s.y}" x2="${t.x}" y2="${t.y}" stroke="${color}" stroke-width="1.5" opacity="0.5"/>`
    })
    nodes.forEach(n => {
      const short = n.id.length > 8 ? n.id.slice(-5) : n.id
      html += `<circle cx="${n.x}" cy="${n.y}" r="8" fill="var(--aegis-accent)" stroke="var(--aegis-bg)" stroke-width="2"
                style="cursor:pointer" data-bssid="${n.id}"/>`
      html += `<text x="${n.x}" y="${n.y + 18}" text-anchor="middle" fill="var(--aegis-muted)" font-size="9">${short}</text>`
    })
    svg.innerHTML = html

    // Click handler
    const clickHandler = (e) => {
      const bssid = e.target.getAttribute('data-bssid')
      if (bssid) selectDevice(bssid)
    }
    svg.addEventListener('click', clickHandler)
    return () => svg.removeEventListener('click', clickHandler)
  }, [meshStatus, selectDevice])

  return (
    <svg ref={svgRef} className="w-full h-full" style={{ background: 'var(--aegis-bg)' }} />
  )
}
