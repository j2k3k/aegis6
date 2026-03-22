import { useRef, useEffect, useCallback } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'

export function MeshGraph() {
  const svgRef = useRef(null)
  const meshStatus = useDeviceStore(s => s.meshStatus)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)

  // Persist drag state across re-renders — refs survive useEffect cleanup
  const dragRef = useRef({ node: null, offsetX: 0, offsetY: 0, active: false })
  // Cache node positions so SSE re-renders preserve drag results
  const positionsRef = useRef({})

  const renderGraph = useCallback(() => {
    if (!svgRef.current || !meshStatus) return

    const svg = svgRef.current
    const width = svg.clientWidth || 400
    const height = svg.clientHeight || 200

    // Build vendor lookup from device lists
    const vendorMap = {}
    ;(wifiDevices || []).forEach(d => { if (d.bssid) vendorMap[d.bssid.toLowerCase()] = d.vendor || '' })
    ;(bleDevices || []).forEach(d => { if (d.mac) vendorMap[d.mac.toLowerCase()] = d.vendor || '' })

    // Build nodes and edges from cluster data
    const clusters = meshStatus.fingerprint_clusters || {}
    const chains = meshStatus.detected_chains || []
    const nodeSet = new Set()
    const edges = []

    Object.entries(clusters).forEach(([key, members]) => {
      members.forEach(m => nodeSet.add(m))
      for (let i = 0; i < members.length; i++) {
        for (let j = i + 1; j < members.length; j++) {
          edges.push({ source: members[i], target: members[j], type: 'cluster' })
        }
      }
    })

    chains.forEach(c => {
      const devs = typeof c === 'string' ? c.split(',').map(s => s.trim()) : (c.devices || [])
      devs.forEach(d => nodeSet.add(d))
      for (let i = 0; i < devs.length - 1; i++) {
        edges.push({ source: devs[i], target: devs[i + 1], type: 'chain' })
      }
    })

    const savedPos = positionsRef.current
    const nodes = Array.from(nodeSet).map((id, i) => ({
      id,
      vendor: vendorMap[id.toLowerCase()] || '',
      // Reuse saved position if we have one (preserves drag results)
      x: savedPos[id]?.x ?? (width / 2 + Math.cos(i * 2.4) * (width * 0.3)),
      y: savedPos[id]?.y ?? (height / 2 + Math.sin(i * 2.4) * (height * 0.3)),
      vx: 0, vy: 0,
    }))

    if (nodes.length === 0) {
      // Don't wipe SVG during an active drag — the user's element would vanish
      if (dragRef.current.active) return
      while (svg.firstChild) svg.removeChild(svg.firstChild)
      const t = document.createElementNS('http://www.w3.org/2000/svg', 'text')
      t.setAttribute('x', width/2); t.setAttribute('y', height/2)
      t.setAttribute('text-anchor', 'middle'); t.setAttribute('fill', 'var(--aegis-muted)')
      t.setAttribute('font-size', '11'); t.textContent = 'No mesh relationships detected'
      svg.appendChild(t)
      return
    }

    const nodeMap = {}
    nodes.forEach(n => { nodeMap[n.id] = n })

    // Only run force simulation for nodes that don't have saved positions
    const hasNewNodes = nodes.some(n => !savedPos[n.id])
    if (hasNewNodes) {
      for (let iter = 0; iter < 30; iter++) {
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
        nodes.forEach(n => {
          n.vx += (width / 2 - n.x) * 0.01
          n.vy += (height / 2 - n.y) * 0.01
          n.x += n.vx * 0.3
          n.y += n.vy * 0.3
          n.vx *= 0.8
          n.vy *= 0.8
          n.x = Math.max(40, Math.min(width - 40, n.x))
          n.y = Math.max(25, Math.min(height - 25, n.y))
        })
      }
    }

    // Save positions for next render
    nodes.forEach(n => { positionsRef.current[n.id] = { x: n.x, y: n.y } })

    // Don't re-render SVG if a drag is active — it would kill the interaction
    if (dragRef.current.active) return

    // Render using safe DOM methods (no innerHTML — prevents XSS from crafted SSIDs/vendor names)
    const NS = 'http://www.w3.org/2000/svg'
    while (svg.firstChild) svg.removeChild(svg.firstChild)

    edges.forEach(e => {
      const s = nodeMap[e.source]
      const t = nodeMap[e.target]
      if (!s || !t) return
      const line = document.createElementNS(NS, 'line')
      line.setAttribute('x1', s.x); line.setAttribute('y1', s.y)
      line.setAttribute('x2', t.x); line.setAttribute('y2', t.y)
      line.setAttribute('stroke', e.type === 'chain' ? 'var(--aegis-danger)' : 'var(--aegis-warning)')
      line.setAttribute('stroke-width', '1.5'); line.setAttribute('opacity', '0.5')
      line.classList.add('mesh-edge')
      line.dataset.src = e.source; line.dataset.tgt = e.target
      svg.appendChild(line)
    })
    nodes.forEach(n => {
      const label = n.vendor && n.vendor !== 'Unknown' ? n.vendor : n.id
      const shortLabel = label.length > 16 ? label.slice(0, 14) + '…' : label

      const circle = document.createElementNS(NS, 'circle')
      circle.setAttribute('cx', n.x); circle.setAttribute('cy', n.y); circle.setAttribute('r', '10')
      circle.setAttribute('fill', 'var(--aegis-accent)'); circle.setAttribute('stroke', 'var(--aegis-bg)')
      circle.setAttribute('stroke-width', '2'); circle.style.cursor = 'grab'
      circle.classList.add('mesh-node'); circle.dataset.bssid = n.id
      svg.appendChild(circle)

      const text1 = document.createElementNS(NS, 'text')
      text1.setAttribute('x', n.x); text1.setAttribute('y', n.y + 20)
      text1.setAttribute('text-anchor', 'middle'); text1.setAttribute('fill', 'var(--aegis-muted)')
      text1.setAttribute('font-size', '8'); text1.setAttribute('pointer-events', 'none')
      text1.textContent = shortLabel
      svg.appendChild(text1)

      const text2 = document.createElementNS(NS, 'text')
      text2.setAttribute('x', n.x); text2.setAttribute('y', n.y + 29)
      text2.setAttribute('text-anchor', 'middle'); text2.setAttribute('fill', 'var(--aegis-muted)')
      text2.setAttribute('font-size', '7'); text2.setAttribute('opacity', '0.6')
      text2.setAttribute('pointer-events', 'none')
      text2.textContent = n.id
      svg.appendChild(text2)
    })
  }, [meshStatus, wifiDevices, bleDevices])

  // Render effect — re-runs on data changes but skips DOM wipe during drag
  useEffect(() => {
    renderGraph()
  }, [renderGraph])

  // Click + drag handlers — separate effect with NO data dependencies
  // so it only runs once on mount and never tears down mid-drag
  useEffect(() => {
    const svg = svgRef.current
    if (!svg) return

    const clickHandler = (e) => {
      if (dragRef.current.didDrag) return // ignore click after drag
      const bssid = e.target.getAttribute('data-bssid')
      if (bssid) selectDevice(bssid)
    }

    const onMouseDown = (e) => {
      const el = e.target.closest('.mesh-node')
      if (!el) return
      dragRef.current.active = true
      dragRef.current.didDrag = false
      dragRef.current.node = el

      const rect = svg.getBoundingClientRect()
      const width = svg.clientWidth || 400
      const height = svg.clientHeight || 200
      const svgX = (e.clientX - rect.left) / rect.width * width
      const svgY = (e.clientY - rect.top) / rect.height * height
      dragRef.current.offsetX = parseFloat(el.getAttribute('cx')) - svgX
      dragRef.current.offsetY = parseFloat(el.getAttribute('cy')) - svgY
      dragRef.current.width = width
      dragRef.current.height = height
      el.style.cursor = 'grabbing'
      e.preventDefault()
    }

    const onMouseMove = (e) => {
      const drag = dragRef.current
      if (!drag.active || !drag.node) return
      drag.didDrag = true

      const rect = svg.getBoundingClientRect()
      const svgX = (e.clientX - rect.left) / rect.width * drag.width
      const svgY = (e.clientY - rect.top) / rect.height * drag.height
      const nx = Math.max(40, Math.min(drag.width - 40, svgX + drag.offsetX))
      const ny = Math.max(25, Math.min(drag.height - 25, svgY + drag.offsetY))
      const bssid = drag.node.getAttribute('data-bssid')

      // Move node circle
      drag.node.setAttribute('cx', nx)
      drag.node.setAttribute('cy', ny)

      // Move labels (next two siblings)
      let sib = drag.node.nextElementSibling
      if (sib && sib.tagName === 'text') { sib.setAttribute('x', nx); sib.setAttribute('y', ny + 20) }
      sib = sib?.nextElementSibling
      if (sib && sib.tagName === 'text') { sib.setAttribute('x', nx); sib.setAttribute('y', ny + 29) }

      // Move connected edges
      svg.querySelectorAll('.mesh-edge').forEach(line => {
        if (line.getAttribute('data-src') === bssid) { line.setAttribute('x1', nx); line.setAttribute('y1', ny) }
        if (line.getAttribute('data-tgt') === bssid) { line.setAttribute('x2', nx); line.setAttribute('y2', ny) }
      })

      // Persist position so next render preserves it
      positionsRef.current[bssid] = { x: nx, y: ny }
    }

    const onMouseUp = () => {
      if (dragRef.current.node) dragRef.current.node.style.cursor = 'grab'
      dragRef.current.active = false
      dragRef.current.node = null
    }

    svg.addEventListener('click', clickHandler)
    svg.addEventListener('mousedown', onMouseDown)
    window.addEventListener('mousemove', onMouseMove)
    window.addEventListener('mouseup', onMouseUp)

    return () => {
      svg.removeEventListener('click', clickHandler)
      svg.removeEventListener('mousedown', onMouseDown)
      window.removeEventListener('mousemove', onMouseMove)
      window.removeEventListener('mouseup', onMouseUp)
    }
  }, [selectDevice])

  return (
    <svg ref={svgRef} className="w-full h-full" style={{ background: 'var(--aegis-bg)' }} />
  )
}
