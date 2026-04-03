/**
 * MeshGraph — interactive SVG graph of device mesh relationships.
 *
 * Subcomponents: MeshToolbar, MeshLegend, MeshMinimap
 * Utilities: meshGraphUtils (buildGraph, layoutNodes, constants)
 */
import { useRef, useEffect, useCallback, useState, useMemo } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'
import {
  EDGE_COLORS, EDGE_LABELS, NODE_RADIUS, LABEL_OFFSET, GROUP_PAD,
  buildGraph, layoutNodes,
} from './meshGraphUtils'
import { MeshToolbar } from './MeshToolbar'
import { MeshLegend } from './MeshLegend'
import { MeshMinimap } from './MeshMinimap'

export function MeshGraph() {
  const containerRef = useRef(null)
  const wrapperRef = useRef(null)
  const meshStatus = useDeviceStore(s => s.meshStatus)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)

  // Responsive container size
  const [containerSize, setContainerSize] = useState({ w: 800, h: 500 })
  useEffect(() => {
    const el = wrapperRef.current
    if (!el) return
    const ro = new ResizeObserver(entries => {
      for (const entry of entries) {
        const { width, height } = entry.contentRect
        if (width > 0 && height > 0) {
          setContainerSize({ w: Math.round(width), h: Math.round(height) })
        }
      }
    })
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const canvasW = containerSize.w
  const canvasH = containerSize.h

  // Zoom/pan state
  const [viewBox, setViewBox] = useState(null)
  const [isPanning, setIsPanning] = useState(false)
  const panStart = useRef(null)
  const positionsRef = useRef({})
  const dragRef = useRef({ node: null, active: false, didDrag: false })
  const [hoveredNode, setHoveredNode] = useState(null)
  const [hoveredEdge, setHoveredEdge] = useState(null)
  const [showLegend, setShowLegend] = useState(true)
  const [showMinimap, setShowMinimap] = useState(true)
  const viewBoxInitialized = useRef(false)
  const userHasInteracted = useRef(false)

  const { nodes, edges, groups } = useMemo(
    () => buildGraph(meshStatus, wifiDevices, bleDevices),
    [meshStatus, wifiDevices, bleDevices]
  )

  const positioned = useMemo(() => {
    const result = layoutNodes(nodes, edges, canvasW, canvasH, positionsRef.current, groups)
    result.forEach(n => { positionsRef.current[n.id] = { x: n.x, y: n.y } })
    return result
  }, [nodes, edges, canvasW, canvasH])

  const nodeMap = useMemo(() => {
    const m = {}
    positioned.forEach(n => { m[n.id] = n })
    return m
  }, [positioned])

  // Initialize viewBox once
  useEffect(() => {
    if (!viewBoxInitialized.current) {
      viewBoxInitialized.current = true
      setViewBox({ x: 0, y: 0, w: canvasW, h: canvasH })
    }
  }, [canvasW, canvasH])

  // Auto-fit when nodes first appear or count changes significantly
  // BUT skip if the user has manually zoomed/panned (respect their view)
  const prevNodeCount = useRef(0)
  useEffect(() => {
    if (userHasInteracted.current) {
      prevNodeCount.current = positioned.length
      return
    }
    if (positioned.length > 0 && (prevNodeCount.current === 0 || Math.abs(positioned.length - prevNodeCount.current) >= 3)) {
      // Small delay to let layout settle
      const timer = setTimeout(() => {
        let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity
        positioned.forEach(n => {
          minX = Math.min(minX, n.x); minY = Math.min(minY, n.y)
          maxX = Math.max(maxX, n.x); maxY = Math.max(maxY, n.y)
        })
        const pad = 80
        setViewBox({
          x: minX - pad, y: minY - pad,
          w: Math.max(200, maxX - minX + pad * 2),
          h: Math.max(120, maxY - minY + pad * 2),
        })
      }, 300)
      prevNodeCount.current = positioned.length
      return () => clearTimeout(timer)
    }
    prevNodeCount.current = positioned.length
  }, [positioned])

  const vb = viewBox || { x: 0, y: 0, w: canvasW, h: canvasH }

  // Full extent for minimap
  const fullExtent = useMemo(() => {
    if (positioned.length === 0) return { x: 0, y: 0, w: canvasW, h: canvasH }
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity
    positioned.forEach(n => {
      minX = Math.min(minX, n.x - NODE_RADIUS)
      minY = Math.min(minY, n.y - NODE_RADIUS)
      maxX = Math.max(maxX, n.x + NODE_RADIUS)
      maxY = Math.max(maxY, n.y + NODE_RADIUS)
    })
    const pad = 40
    return {
      x: minX - pad, y: minY - pad,
      w: Math.max(200, maxX - minX + pad * 2),
      h: Math.max(120, maxY - minY + pad * 2),
    }
  }, [positioned, canvasW, canvasH])

  // Group bounding boxes
  const groupBoxes = useMemo(() => {
    const boxes = []
    Object.entries(groups).forEach(([ssid, memberIds]) => {
      if (ssid === '_ungrouped' || memberIds.length < 2) return
      let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity
      memberIds.forEach(id => {
        const n = nodeMap[id]
        if (!n) return
        minX = Math.min(minX, n.x); minY = Math.min(minY, n.y)
        maxX = Math.max(maxX, n.x); maxY = Math.max(maxY, n.y)
      })
      if (minX < Infinity) {
        boxes.push({
          ssid,
          x: minX - GROUP_PAD, y: minY - GROUP_PAD,
          w: maxX - minX + GROUP_PAD * 2, h: maxY - minY + GROUP_PAD * 2,
        })
      }
    })
    return boxes
  }, [groups, nodeMap])

  // Active edge types for legend
  const edgeTypes = useMemo(() => {
    const types = new Set()
    edges.forEach(e => types.add(e.type))
    return types
  }, [edges])

  // ── Interaction handlers ──────────────────────────────────────

  const handleWheel = useCallback((e) => {
    e.preventDefault()
    userHasInteracted.current = true
    const svg = containerRef.current
    if (!svg) return
    const rect = svg.getBoundingClientRect()
    const mx = (e.clientX - rect.left) / rect.width
    const my = (e.clientY - rect.top) / rect.height
    setViewBox(prev => {
      const p = prev || { x: 0, y: 0, w: canvasW, h: canvasH }
      const factor = e.deltaY > 0 ? 1.15 : 0.87
      const nw = Math.max(100, Math.min(canvasW * 3, p.w * factor))
      const nh = Math.max(60, Math.min(canvasH * 3, p.h * factor))
      return { x: p.x + (p.w - nw) * mx, y: p.y + (p.h - nh) * my, w: nw, h: nh }
    })
  }, [canvasW, canvasH])

  const handleMouseDown = useCallback((e) => {
    if (e.target.closest('.mesh-node-group')) return
    if (e.button === 0 || e.button === 1) {
      userHasInteracted.current = true
      setIsPanning(true)
      panStart.current = { x: e.clientX, y: e.clientY, vb: { ...vb } }
      e.preventDefault()
    }
  }, [vb])

  const handleMouseMove = useCallback((e) => {
    if (isPanning && panStart.current) {
      const svg = containerRef.current
      if (!svg) return
      const rect = svg.getBoundingClientRect()
      const dx = (e.clientX - panStart.current.x) / rect.width * panStart.current.vb.w
      const dy = (e.clientY - panStart.current.y) / rect.height * panStart.current.vb.h
      setViewBox({
        ...panStart.current.vb,
        x: panStart.current.vb.x - dx,
        y: panStart.current.vb.y - dy,
      })
    }

    // Node drag
    const drag = dragRef.current
    if (drag.active && drag.nodeId) {
      drag.didDrag = true
      const svg = containerRef.current
      if (!svg) return
      const rect = svg.getBoundingClientRect()
      const svgX = vb.x + ((e.clientX - rect.left) / rect.width) * vb.w
      const svgY = vb.y + ((e.clientY - rect.top) / rect.height) * vb.h
      const nx = svgX + drag.offsetX
      const ny = svgY + drag.offsetY
      positionsRef.current[drag.nodeId] = { x: nx, y: ny }
      // Direct DOM update for smoothness
      const nodeG = svg.querySelector(`[data-node-id="${drag.nodeId}"]`)
      if (nodeG) {
        nodeG.querySelector('circle')?.setAttribute('cx', nx)
        nodeG.querySelector('circle')?.setAttribute('cy', ny)
        const texts = nodeG.querySelectorAll('text')
        if (texts[0]) { texts[0].setAttribute('x', nx); texts[0].setAttribute('y', ny + LABEL_OFFSET) }
        if (texts[1]) { texts[1].setAttribute('x', nx); texts[1].setAttribute('y', ny + LABEL_OFFSET + 11) }
      }
      // Update edges
      svg.querySelectorAll(`line[data-src="${drag.nodeId}"]`).forEach(l => {
        l.setAttribute('x1', nx); l.setAttribute('y1', ny)
      })
      svg.querySelectorAll(`line[data-tgt="${drag.nodeId}"]`).forEach(l => {
        l.setAttribute('x2', nx); l.setAttribute('y2', ny)
      })
    }
  }, [isPanning, vb])

  const handleMouseUp = useCallback(() => {
    setIsPanning(false)
    panStart.current = null
    if (dragRef.current.active) {
      dragRef.current.active = false
      dragRef.current.nodeId = null
    }
  }, [])

  useEffect(() => {
    window.addEventListener('mousemove', handleMouseMove)
    window.addEventListener('mouseup', handleMouseUp)
    return () => {
      window.removeEventListener('mousemove', handleMouseMove)
      window.removeEventListener('mouseup', handleMouseUp)
    }
  }, [handleMouseMove, handleMouseUp])

  useEffect(() => {
    const svg = containerRef.current
    if (!svg) return
    svg.addEventListener('wheel', handleWheel, { passive: false })
    return () => svg.removeEventListener('wheel', handleWheel)
  }, [handleWheel])

  const handleNodeMouseDown = useCallback((e, nodeId) => {
    e.stopPropagation()
    e.preventDefault()
    const svg = containerRef.current
    if (!svg) return
    const rect = svg.getBoundingClientRect()
    const svgX = vb.x + ((e.clientX - rect.left) / rect.width) * vb.w
    const svgY = vb.y + ((e.clientY - rect.top) / rect.height) * vb.h
    const pos = positionsRef.current[nodeId] || { x: 0, y: 0 }
    dragRef.current = {
      active: true, nodeId, didDrag: false,
      offsetX: pos.x - svgX, offsetY: pos.y - svgY,
    }
  }, [vb])

  const handleNodeClick = useCallback((e, nodeId) => {
    if (dragRef.current.didDrag) return
    selectDevice(nodeId)
  }, [selectDevice])

  const fitToView = useCallback(() => {
    userHasInteracted.current = false // re-enable auto-fit after manual fit
    if (positioned.length === 0) {
      setViewBox({ x: 0, y: 0, w: canvasW, h: canvasH })
      return
    }
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity
    positioned.forEach(n => {
      minX = Math.min(minX, n.x); minY = Math.min(minY, n.y)
      maxX = Math.max(maxX, n.x); maxY = Math.max(maxY, n.y)
    })
    const pad = 80
    setViewBox({
      x: minX - pad, y: minY - pad,
      w: Math.max(200, maxX - minX + pad * 2),
      h: Math.max(120, maxY - minY + pad * 2),
    })
  }, [positioned, canvasW, canvasH])

  const handleMinimapClick = useCallback((e) => {
    const rect = e.currentTarget.getBoundingClientRect()
    const mx = (e.clientX - rect.left) / rect.width
    const my = (e.clientY - rect.top) / rect.height
    const cx = fullExtent.x + mx * fullExtent.w
    const cy = fullExtent.y + my * fullExtent.h
    setViewBox(prev => {
      const p = prev || { x: 0, y: 0, w: canvasW, h: canvasH }
      return { ...p, x: cx - p.w / 2, y: cy - p.h / 2 }
    })
  }, [fullExtent, canvasW, canvasH])

  const getEdgeMid = (e) => {
    const s = nodeMap[e.source]
    const t = nodeMap[e.target]
    if (!s || !t) return null
    return { x: (s.x + t.x) / 2, y: (s.y + t.y) / 2 }
  }

  // ── Empty state ───────────────────────────────────────────────

  if (positioned.length === 0) {
    return (
      <div ref={wrapperRef} className="w-full h-full flex items-center justify-center" style={{ color: 'var(--aegis-muted)' }}>
        <div className="text-center">
          <div className="text-2xl mb-2" style={{ opacity: 0.3 }}>⬡</div>
          <div className="text-xs">No mesh relationships detected</div>
          <div className="text-[10px] mt-1" style={{ opacity: 0.5 }}>
            Clusters and chains will appear as devices are analyzed
          </div>
        </div>
      </div>
    )
  }

  // ── Render ────────────────────────────────────────────────────

  return (
    <div ref={wrapperRef} className="w-full h-full relative" style={{ background: 'var(--aegis-bg2)' }}>
      <MeshToolbar
        canvasW={canvasW} canvasH={canvasH} setViewBox={setViewBox}
        showLegend={showLegend} setShowLegend={setShowLegend}
        showMinimap={showMinimap} setShowMinimap={setShowMinimap}
        fitToView={fitToView}
      />

      {showLegend && <MeshLegend edgeTypes={edgeTypes} />}

      {/* Node count badge */}
      <div className="absolute top-2 left-2 z-10 text-[10px] px-2 py-0.5 rounded"
           style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
        {positioned.length} node{positioned.length !== 1 ? 's' : ''} · {edges.length} edge{edges.length !== 1 ? 's' : ''}
      </div>

      {showMinimap && (
        <MeshMinimap
          positioned={positioned} edges={edges} nodeMap={nodeMap}
          vb={vb} fullExtent={fullExtent} onMinimapClick={handleMinimapClick}
        />
      )}

      {/* SVG Canvas */}
      <svg
        ref={containerRef}
        className="w-full h-full"
        viewBox={`${vb.x} ${vb.y} ${vb.w} ${vb.h}`}
        preserveAspectRatio="xMidYMid meet"
        style={{ cursor: isPanning ? 'grabbing' : 'grab' }}
        onMouseDown={handleMouseDown}
      >
        {/* Grid pattern */}
        <defs>
          <pattern id="mesh-grid" width="50" height="50" patternUnits="userSpaceOnUse">
            <path d="M 50 0 L 0 0 0 50" fill="none" stroke="var(--aegis-border)" strokeWidth="0.3" opacity="0.3" />
          </pattern>
        </defs>
        <rect x={vb.x - 500} y={vb.y - 500} width={vb.w + 1000} height={vb.h + 1000}
              fill="url(#mesh-grid)" />

        {/* SSID group bounding boxes */}
        {groupBoxes.map(g => (
          <g key={`group-${g.ssid}`}>
            <rect x={g.x} y={g.y} width={g.w} height={g.h}
                  rx="8" ry="8" fill="var(--aegis-accent)" fillOpacity="0.04"
                  stroke="var(--aegis-accent)" strokeWidth="1" strokeOpacity="0.15"
                  strokeDasharray="4 4" />
            <text x={g.x + 6} y={g.y + 12} fontSize="9"
                  fill="var(--aegis-accent)" opacity="0.4" fontWeight="500">
              {g.ssid}
            </text>
          </g>
        ))}

        {/* Edges */}
        {edges.map((e, i) => {
          const s = nodeMap[e.source]
          const t = nodeMap[e.target]
          if (!s || !t) return null
          const isHovered = hoveredEdge === i
          return (
            <g key={`edge-${i}`}>
              <line
                x1={s.x} y1={s.y} x2={t.x} y2={t.y}
                stroke={EDGE_COLORS[e.type] || 'var(--aegis-muted)'}
                strokeWidth={isHovered ? 2.5 : 1.5}
                opacity={isHovered ? 0.9 : 0.4}
                data-src={e.source} data-tgt={e.target}
                style={{ transition: 'opacity 0.15s' }}
              />
              <line
                x1={s.x} y1={s.y} x2={t.x} y2={t.y}
                stroke="transparent" strokeWidth="12"
                onMouseEnter={() => setHoveredEdge(i)}
                onMouseLeave={() => setHoveredEdge(null)}
                style={{ cursor: 'pointer' }}
              />
              {isHovered && (() => {
                const mid = getEdgeMid(e)
                if (!mid) return null
                return (
                  <g>
                    <rect x={mid.x - 24} y={mid.y - 8} width="48" height="14" rx="3"
                          fill="var(--aegis-bg2)" stroke={EDGE_COLORS[e.type]} strokeWidth="0.5" />
                    <text x={mid.x} y={mid.y + 3} textAnchor="middle"
                          fontSize="8" fontWeight="600" fill={EDGE_COLORS[e.type]}>
                      {EDGE_LABELS[e.type] || e.type}
                    </text>
                  </g>
                )
              })()}
            </g>
          )
        })}

        {/* Nodes */}
        {positioned.map(n => {
          const isHovered = hoveredNode === n.id
          const label = n.vendor && n.vendor !== 'Unknown' ? n.vendor : n.id
          const shortLabel = label.length > 18 ? label.slice(0, 16) + '\u2026' : label

          return (
            <g key={n.id} className="mesh-node-group" data-node-id={n.id}
               style={{ cursor: 'grab' }}>
              {isHovered && (
                <circle cx={n.x} cy={n.y} r={NODE_RADIUS + 4}
                        fill="none" stroke="var(--aegis-accent)" strokeWidth="1.5"
                        opacity="0.4" />
              )}
              <circle cx={n.x} cy={n.y} r={NODE_RADIUS}
                      fill="var(--aegis-accent)"
                      fillOpacity={isHovered ? 1 : 0.8}
                      stroke="var(--aegis-bg)" strokeWidth="2.5"
                      onMouseDown={(e) => handleNodeMouseDown(e, n.id)}
                      onClick={(e) => handleNodeClick(e, n.id)}
                      onMouseEnter={() => setHoveredNode(n.id)}
                      onMouseLeave={() => setHoveredNode(null)}
                      style={{ cursor: 'grab', transition: 'fill-opacity 0.15s' }}
              />
              <text x={n.x} y={n.y + LABEL_OFFSET} textAnchor="middle"
                    fill="var(--aegis-text)" fontSize="9" fontWeight="500"
                    pointerEvents="none" opacity={isHovered ? 1 : 0.8}>
                {shortLabel}
              </text>
              <text x={n.x} y={n.y + LABEL_OFFSET + 11} textAnchor="middle"
                    fill="var(--aegis-muted)" fontSize="7.5"
                    pointerEvents="none" opacity="0.6">
                {n.id}
              </text>
              {n.ssid && n.ssid !== label && isHovered && (
                <text x={n.x} y={n.y - NODE_RADIUS - 6} textAnchor="middle"
                      fill="var(--aegis-accent)" fontSize="8" fontWeight="500"
                      pointerEvents="none">
                  {n.ssid}
                </text>
              )}
            </g>
          )
        })}
      </svg>
    </div>
  )
}
