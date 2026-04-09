/**
 * MeshGraph — interactive SVG graph of device mesh relationships.
 *
 * Features:
 *   - Risk-based node sizing + coloring (from riskScores in deviceStore)
 *   - Edge type filtering (cluster/chain toggles)
 *   - Stronger SSID group boxes with larger labels
 *   - Smart labels: only threat nodes show labels by default, rest on hover
 *   - Threat summary strip at top with click-to-focus
 *   - Force-directed layout with collision resolution
 *   - Right-click context menu: Dim, Hide, Add to Investigation, Authorize/Deauthorize
 *   - Node drag, pan, zoom, minimap
 *
 * Subcomponents: MeshToolbar, MeshLegend, MeshMinimap
 * Utilities: meshGraphUtils (buildGraph, layoutNodes, constants)
 */
import { useRef, useEffect, useCallback, useState, useMemo } from 'react'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { useUIStore } from '../../stores/uiStore'
import { useHuntStore } from '../../stores/huntStore'
import { addItemToInvestigation } from '../../hooks/useInvestigationActions'
import {
  EDGE_COLORS, EDGE_LABELS, EDGE_DASH, NODE_RADIUS, LABEL_OFFSET, GROUP_PAD,
  RISK_COLORS, NODE_RADIUS_BASE, nodeRadius, ssidColor,
  buildGraph, layoutNodes,
} from './meshGraphUtils'
import { MeshToolbar } from './MeshToolbar'
import { MeshLegend } from './MeshLegend'
import { DraggablePanel } from './DraggablePanel'
import { MeshMinimap } from './MeshMinimap'

// ── Risk color helper ──────────────────────────────────────────
function riskColor(level) {
  return RISK_COLORS[level] || RISK_COLORS.normal
}

// ── Threat Summary Strip (elevated) ─────────────────────────────
function ThreatStrip({ nodes, onFocusNode, dismissedThreats, onDismiss }) {
  const threats = useMemo(() =>
    nodes
      .filter(n => n.riskScore >= 40 && !dismissedThreats.has(n.id))
      .sort((a, b) => b.riskScore - a.riskScore)
      .slice(0, 10),
    [nodes, dismissedThreats]
  )

  if (threats.length === 0) return null

  return (
    <div className="absolute top-9 left-2 right-16 z-10 flex items-center gap-1.5 overflow-x-auto py-1 px-1"
         style={{ scrollbarWidth: 'none', background: 'var(--aegis-bg2)', borderRadius: 6, border: '1px solid var(--aegis-border)', opacity: 0.95 }}>
      <span className="text-[10px] font-bold shrink-0 mr-1 px-1" style={{ color: 'var(--aegis-danger)' }}>THREATS</span>
      {threats.map(n => {
        const color = riskColor(n.riskLevel)
        return (
          <div key={n.id} className="relative shrink-0 group">
            <button
                  onClick={() => onFocusNode(n.id)}
                  className="flex items-center gap-1.5 px-2 py-1 rounded-md text-[11px] hover:opacity-80 transition-opacity"
                  style={{
                    background: `${color}22`,
                    border: `1px solid ${color}50`,
                    color,
                    cursor: 'pointer',
                  }}
                  title={`${n.vendor || n.id} — Risk: ${n.riskScore} (${n.riskLevel})${n.alertCount ? ` — ${n.alertCount} alert(s)` : ''}`}>
              <span style={{
                width: 8, height: 8, borderRadius: '50%',
                background: color, display: 'inline-block',
              }} />
              <span className="truncate" style={{ maxWidth: 90, fontWeight: 500 }}>
                {n.vendor && n.vendor !== 'Unknown' ? n.vendor : n.id.slice(-8)}
              </span>
              <span style={{ fontWeight: 700, fontSize: 12 }}>{n.riskScore}</span>
              {n.alertCount > 0 && (
                <span className="inline-flex items-center gap-0.5" style={{ fontSize: 9, opacity: 0.8 }}>
                  <svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" /><line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" />
                  </svg>
                  {n.alertCount}
                </span>
              )}
            </button>
            {/* Dismiss X — visible on hover */}
            <button
              className="absolute -top-1 -right-1 hidden group-hover:flex items-center justify-center rounded-full"
              style={{
                width: 14, height: 14,
                background: 'var(--aegis-bg)', border: `1px solid ${color}60`,
                cursor: 'pointer', padding: 0,
              }}
              onClick={(e) => { e.stopPropagation(); onDismiss(n.id) }}
              title="Dismiss from threat strip">
              <svg width="8" height="8" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="3" strokeLinecap="round">
                <line x1="6" y1="6" x2="18" y2="18" /><line x1="6" y1="18" x2="18" y2="6" />
              </svg>
            </button>
          </div>
        )
      })}
    </div>
  )
}

// ── Edge Type Toggles ────────────────────────────────────────
function EdgeTypeToggles({ edgeTypes, hiddenEdgeTypes, setHiddenEdgeTypes }) {
  const allTypes = ['cluster', 'chain', 'multi_bssid', 'probe']
  const activeTypes = allTypes.filter(t => edgeTypes.has(t))
  if (activeTypes.length === 0) return null

  return (
    <div className="flex items-center gap-1">
      {activeTypes.map(type => {
        const hidden = hiddenEdgeTypes.has(type)
        return (
          <button key={type}
                  onClick={() => {
                    setHiddenEdgeTypes(prev => {
                      const next = new Set(prev)
                      if (next.has(type)) next.delete(type)
                      else next.add(type)
                      return next
                    })
                  }}
                  className="text-[9px] px-1.5 py-0.5 rounded transition-opacity"
                  style={{
                    background: hidden ? 'var(--aegis-bg3)' : `${EDGE_COLORS[type]}20`,
                    color: hidden ? 'var(--aegis-muted)' : EDGE_COLORS[type],
                    border: `1px solid ${hidden ? 'var(--aegis-border)' : EDGE_COLORS[type]}`,
                    opacity: hidden ? 0.5 : 1,
                    cursor: 'pointer',
                    textDecoration: hidden ? 'line-through' : 'none',
                  }}
                  title={`${hidden ? 'Show' : 'Hide'} ${EDGE_LABELS[type]} edges`}>
            {EDGE_LABELS[type]}
          </button>
        )
      })}
    </div>
  )
}


// ── Context Menu SVG Icons (11x11) ───────────────────────────
const CtxIconDim = () => (
  <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-muted)" strokeWidth="2" strokeLinecap="round">
    <circle cx="12" cy="12" r="10" /><path d="M12 2a10 10 0 010 20" fill="var(--aegis-muted)" fillOpacity="0.4" />
  </svg>
)
const CtxIconHide = () => (
  <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-muted)" strokeWidth="2.5" strokeLinecap="round">
    <line x1="6" y1="6" x2="18" y2="18" /><line x1="6" y1="18" x2="18" y2="6" />
  </svg>
)
const CtxIconClipboard = () => (
  <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-muted)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <rect x="8" y="2" width="8" height="4" rx="1" /><path d="M16 4h2a2 2 0 012 2v14a2 2 0 01-2 2H6a2 2 0 01-2-2V6a2 2 0 012-2h2" />
  </svg>
)
const CtxIconTarget = () => (
  <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-muted)" strokeWidth="2" strokeLinecap="round">
    <circle cx="12" cy="12" r="10" /><circle cx="12" cy="12" r="6" /><circle cx="12" cy="12" r="2" fill="var(--aegis-muted)" />
  </svg>
)
const CtxIconCheck = () => (
  <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-muted)" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round">
    <polyline points="4 12 10 18 20 6" />
  </svg>
)
const CtxIconUnlock = () => (
  <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-muted)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <rect x="3" y="11" width="18" height="11" rx="2" /><path d="M7 11V7a5 5 0 019.9-1" />
  </svg>
)

// ── Context Menu ──────────────────────────────────────────────

function NodeContextMenu({ x, y, nodeId, nodeData, onClose, onDim, onHide, onDimSSID, onHideSSID, onInvestigate, onAuthorize, onHunt }) {
  const investigations = useEventStore(s => s.investigations)
  const openInvestigations = (investigations || []).filter(i => i.status !== 'closed')
  const [showInvSub, setShowInvSub] = useState(false)
  const isAuthorized = nodeData?.authorized

  useEffect(() => {
    const close = (e) => {
      if (!e.target.closest('.mesh-ctx-menu')) onClose()
    }
    window.addEventListener('mousedown', close)
    return () => window.removeEventListener('mousedown', close)
  }, [onClose])

  const menuStyle = {
    position: 'fixed', left: x, top: y, zIndex: 9999,
    background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)',
    borderRadius: 8, padding: '4px 0', minWidth: 180,
    boxShadow: '0 8px 24px rgba(0,0,0,0.3)',
  }

  const itemStyle = {
    padding: '6px 12px', fontSize: 11, cursor: 'pointer',
    display: 'flex', alignItems: 'center', gap: 8,
    color: 'var(--aegis-text)',
  }

  const hoverClass = 'mesh-ctx-item'

  // Show risk info in header
  const riskLabel = nodeData?.riskScore > 0
    ? `${nodeData.riskLevel?.toUpperCase()} (${nodeData.riskScore})`
    : null

  return (
    <div className="mesh-ctx-menu" style={menuStyle}>
      <div className="text-[9px] px-3 py-1 truncate" style={{ color: 'var(--aegis-muted)', borderBottom: '1px solid var(--aegis-border)', marginBottom: 2 }}>
        {nodeData?.vendor || nodeId}
        {riskLabel && (
          <span className="ml-2" style={{ color: riskColor(nodeData.riskLevel), fontWeight: 600 }}>
            {riskLabel}
          </span>
        )}
      </div>

      <div className={hoverClass} style={itemStyle}
           onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg3)'}
           onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
           onClick={() => { onDim(nodeId); onClose() }}>
        <CtxIconDim /> Dim
      </div>

      <div className={hoverClass} style={itemStyle}
           onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg3)'}
           onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
           onClick={() => { onHide(nodeId); onClose() }}>
        <CtxIconHide /> Hide from graph
      </div>

      {/* SSID group actions */}
      {nodeData?.ssid && !/^hidden$/i.test(nodeData.ssid) && !nodeData.ssid.startsWith('<') && (
        <>
          <div style={{ borderTop: '1px solid var(--aegis-border)', margin: '2px 0' }} />
          <div className="text-[8px] px-3 py-0.5" style={{ color: 'var(--aegis-muted)' }}>
            SSID: {nodeData.ssid}
          </div>
          <div className={hoverClass} style={itemStyle}
               onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg3)'}
               onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
               onClick={() => { onDimSSID(nodeData.ssid); onClose() }}>
            <CtxIconDim /> Dim SSID group
          </div>
          <div className={hoverClass} style={itemStyle}
               onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg3)'}
               onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
               onClick={() => { onHideSSID(nodeData.ssid); onClose() }}>
            <CtxIconHide /> Hide SSID group
          </div>
        </>
      )}

      <div style={{ borderTop: '1px solid var(--aegis-border)', margin: '2px 0' }} />

      <div className={hoverClass} style={{ ...itemStyle, position: 'relative' }}
           onMouseEnter={e => { e.currentTarget.style.background = 'var(--aegis-bg3)'; setShowInvSub(true) }}
           onMouseLeave={e => { e.currentTarget.style.background = 'transparent'; setShowInvSub(false) }}
           onClick={() => setShowInvSub(!showInvSub)}>
        <CtxIconClipboard /> Add to Investigation
        <span style={{ marginLeft: 'auto', fontSize: 9, opacity: 0.4 }}>▸</span>
        {showInvSub && openInvestigations.length > 0 && (
          <div
            onMouseEnter={() => setShowInvSub(true)}
            onMouseLeave={() => setShowInvSub(false)}
            style={{
              position: 'absolute', left: '100%', top: -4, marginLeft: 0,
              paddingLeft: 6,
            }}>
            <div style={{
              background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)',
              borderRadius: 8, padding: '4px 0', minWidth: 160,
              boxShadow: '0 8px 24px rgba(0,0,0,0.3)',
            }}>
              {openInvestigations.map(inv => (
                <div key={inv.id} style={{ ...itemStyle, fontSize: 10 }}
                     onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg3)'}
                     onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
                     onClick={(e) => { e.stopPropagation(); onInvestigate(nodeId, inv.id); onClose() }}>
                  {inv.title || inv.id}
                </div>
              ))}
            </div>
          </div>
        )}
        {showInvSub && openInvestigations.length === 0 && (
          <div
            onMouseEnter={() => setShowInvSub(true)}
            onMouseLeave={() => setShowInvSub(false)}
            style={{
              position: 'absolute', left: '100%', top: -4, marginLeft: 0,
              paddingLeft: 6,
            }}>
            <div style={{
              background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)',
              borderRadius: 8, padding: '8px 12px', minWidth: 140,
              boxShadow: '0 8px 24px rgba(0,0,0,0.3)',
              color: 'var(--aegis-muted)', fontSize: 10,
            }}>
              No open investigations
            </div>
          </div>
        )}
      </div>

      <div style={{ borderTop: '1px solid var(--aegis-border)', margin: '2px 0' }} />

      <div className={hoverClass} style={itemStyle}
           onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg3)'}
           onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
           onClick={() => { onHunt(nodeId, nodeData); onClose() }}>
        <CtxIconTarget /> Hunt this Device
      </div>

      <div style={{ borderTop: '1px solid var(--aegis-border)', margin: '2px 0' }} />

      <div className={hoverClass} style={itemStyle}
           onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg3)'}
           onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
           onClick={() => { onAuthorize(nodeId); onClose() }}>
        {isAuthorized ? <CtxIconUnlock /> : <CtxIconCheck />}
        {isAuthorized ? 'Deauthorize' : 'Authorize'}
      </div>
    </div>
  )
}


// ── Main MeshGraph ──────────────────────────────────────────────

export function MeshGraph() {
  const containerRef = useRef(null)
  const wrapperRef = useRef(null)
  const meshStatus = useDeviceStore(s => s.meshStatus)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const toggleAuthorize = useDeviceStore(s => s.toggleAuthorize)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)
  const riskScores = useDeviceStore(s => s.riskScores)
  const alerts = useEventStore(s => s.alerts)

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
  const [dimAuthorized, setDimAuthorized] = useState(true)
  const [threatFocus, setThreatFocus] = useState(false)    // Threat Focus mode
  const [showLabels, setShowLabels] = useState(true)        // Label visibility toggle
  const [ssidLimit, setSsidLimit] = useState(0)             // 0 = show all SSIDs
  const [dimAllGroups, setDimAllGroups] = useState(false)   // Dim ALL nodes (incl. non-SSID)
  const viewBoxInitialized = useRef(false)
  const userHasInteracted = useRef(false)

  // Per-node visual state: dimmed or hidden
  const [dimmedNodes, setDimmedNodes] = useState(new Set())
  const [hiddenNodes, setHiddenNodes] = useState(new Set())
  const [dimmedSsids, setDimmedSsids] = useState(new Set())
  const [dismissedThreats, setDismissedThreats] = useState(new Set())

  // Edge type filtering: chains hidden by default (they clutter the view)
  const [hiddenEdgeTypes, setHiddenEdgeTypes] = useState(new Set(['chain']))

  // Pause/freeze: data stops updating but interaction still works
  const [meshPaused, setMeshPaused] = useState(false)
  const frozenGraph = useRef(null)

  // Context menu
  const [ctxMenu, setCtxMenu] = useState(null) // { x, y, nodeId, nodeData }

  const liveGraph = useMemo(
    () => buildGraph(meshStatus, wifiDevices, bleDevices, riskScores, alerts),
    [meshStatus, wifiDevices, bleDevices, riskScores, alerts]
  )

  // When paused, freeze the graph; when unpaused, use live data
  if (meshPaused && !frozenGraph.current) {
    frozenGraph.current = liveGraph
  } else if (!meshPaused) {
    frozenGraph.current = null
  }
  const { nodes, edges, groups } = meshPaused && frozenGraph.current ? frozenGraph.current : liveGraph

  const positioned = useMemo(() => {
    const result = layoutNodes(nodes, edges, canvasW, canvasH, positionsRef.current, groups)
    result.forEach(n => { positionsRef.current[n.id] = { x: n.x, y: n.y } })
    return result
  }, [nodes, edges, canvasW, canvasH])

  // Filter out hidden nodes for rendering
  const visibleNodes = useMemo(() => positioned.filter(n => !hiddenNodes.has(n.id)), [positioned, hiddenNodes])
  const visibleNodeIds = useMemo(() => new Set(visibleNodes.map(n => n.id)), [visibleNodes])
  // Apply edge type filter + hidden node filter
  const visibleEdges = useMemo(() =>
    edges.filter(e =>
      visibleNodeIds.has(e.source) &&
      visibleNodeIds.has(e.target) &&
      !hiddenEdgeTypes.has(e.type)
    ),
    [edges, visibleNodeIds, hiddenEdgeTypes]
  )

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
  const prevNodeCount = useRef(0)
  useEffect(() => {
    if (userHasInteracted.current) {
      prevNodeCount.current = visibleNodes.length
      return
    }
    if (visibleNodes.length > 0 && (prevNodeCount.current === 0 || Math.abs(visibleNodes.length - prevNodeCount.current) >= 3)) {
      const timer = setTimeout(() => {
        let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity
        visibleNodes.forEach(n => {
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
      prevNodeCount.current = visibleNodes.length
      return () => clearTimeout(timer)
    }
    prevNodeCount.current = visibleNodes.length
  }, [visibleNodes])

  const vb = viewBox || { x: 0, y: 0, w: canvasW, h: canvasH }

  // Full extent for minimap
  const fullExtent = useMemo(() => {
    if (visibleNodes.length === 0) return { x: 0, y: 0, w: canvasW, h: canvasH }
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity
    visibleNodes.forEach(n => {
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
  }, [visibleNodes, canvasW, canvasH])

  // Build SSID color map for the legend (only SSIDs with 2+ visible members)
  const ssidLegendItems = useMemo(() => {
    const SKIP = new Set(['_ungrouped', 'HIDDEN', '<HIDDEN>', ''])
    const items = []
    Object.entries(groups).forEach(([ssid, memberIds]) => {
      if (SKIP.has(ssid)) return
      if (/^hidden$/i.test(ssid) || ssid.startsWith('<')) return
      const visCount = memberIds.filter(id => visibleNodeIds.has(id)).length
      if (visCount < 2) return
      items.push({ ssid, color: ssidColor(ssid), count: visCount })
    })
    items.sort((a, b) => b.count - a.count)
    return ssidLimit > 0 ? items.slice(0, ssidLimit) : items
  }, [groups, visibleNodeIds, ssidLimit])

  // Active edge types for legend / toggles
  const edgeTypes = useMemo(() => {
    const types = new Set()
    // Show all types that exist in graph (not just visible), so user can toggle them
    edges.forEach(e => types.add(e.type))
    return types
  }, [edges])

  // ── Node actions ──────────────────────────────────────────────

  const handleDimNode = useCallback((nodeId) => {
    setDimmedNodes(prev => {
      const next = new Set(prev)
      if (next.has(nodeId)) next.delete(nodeId)
      else next.add(nodeId)
      return next
    })
  }, [])

  const handleHideNode = useCallback((nodeId) => {
    setHiddenNodes(prev => new Set(prev).add(nodeId))
  }, [])

  const handleInvestigate = useCallback(async (nodeId, invId) => {
    const node = nodeMap[nodeId]
    await addItemToInvestigation(invId, {
      item_type: 'device',
      item_id: nodeId,
      item_label: node?.vendor || nodeId,
      item_data: { bssid: nodeId, source: 'mesh_graph' },
    })
  }, [nodeMap])

  const handleAuthorize = useCallback((nodeId) => {
    toggleAuthorize(nodeId)
  }, [toggleAuthorize])

  const handleDimSSID = useCallback((ssid) => {
    const ids = groups[ssid] || []
    setDimmedNodes(prev => {
      const next = new Set(prev)
      // Toggle: if all are already dimmed, undim them
      const allDimmed = ids.every(id => next.has(id))
      ids.forEach(id => allDimmed ? next.delete(id) : next.add(id))
      return next
    })
  }, [groups])

  const handleHideSSID = useCallback((ssid) => {
    const ids = groups[ssid] || []
    setHiddenNodes(prev => {
      const next = new Set(prev)
      ids.forEach(id => next.add(id))
      return next
    })
  }, [groups])

  const handleShowAll = useCallback(() => {
    setHiddenNodes(new Set())
    setDimmedNodes(new Set())
  }, [])

  // Focus on a specific node (used by threat strip)
  const handleFocusNode = useCallback((nodeId) => {
    const pos = positionsRef.current[nodeId]
    if (!pos) return
    userHasInteracted.current = true
    setViewBox(prev => {
      const p = prev || { x: 0, y: 0, w: canvasW, h: canvasH }
      // Zoom in to ~400x300 area centered on node
      const zoomW = Math.min(p.w, 400)
      const zoomH = Math.min(p.h, 300)
      return { x: pos.x - zoomW / 2, y: pos.y - zoomH / 2, w: zoomW, h: zoomH }
    })
    setHoveredNode(nodeId)
    // Clear hover after 2s
    setTimeout(() => setHoveredNode(null), 2000)
  }, [canvasW, canvasH])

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
        nodeG.querySelectorAll('circle').forEach(c => {
          c.setAttribute('cx', nx)
          c.setAttribute('cy', ny)
        })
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

  const handleNodeContextMenu = useCallback((e, nodeId) => {
    e.preventDefault()
    e.stopPropagation()
    const node = nodeMap[nodeId]
    setCtxMenu({ x: e.clientX, y: e.clientY, nodeId, nodeData: node })
  }, [nodeMap])

  const fitToView = useCallback(() => {
    userHasInteracted.current = false
    if (visibleNodes.length === 0) {
      setViewBox({ x: 0, y: 0, w: canvasW, h: canvasH })
      return
    }
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity
    visibleNodes.forEach(n => {
      minX = Math.min(minX, n.x); minY = Math.min(minY, n.y)
      maxX = Math.max(maxX, n.x); maxY = Math.max(maxY, n.y)
    })
    const pad = 80
    setViewBox({
      x: minX - pad, y: minY - pad,
      w: Math.max(200, maxX - minX + pad * 2),
      h: Math.max(120, maxY - minY + pad * 2),
    })
  }, [visibleNodes, canvasW, canvasH])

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

  // Build set of 1-hop neighbor IDs for threat focus mode
  const threatNeighborIds = useMemo(() => {
    if (!threatFocus) return null
    const threatIds = new Set(nodes.filter(n => n.riskScore >= 40).map(n => n.id))
    const neighbors = new Set(threatIds)
    edges.forEach(e => {
      if (threatIds.has(e.source)) neighbors.add(e.target)
      if (threatIds.has(e.target)) neighbors.add(e.source)
    })
    return neighbors
  }, [threatFocus, nodes, edges])

  // Determine if a node should be dimmed
  const isNodeDimmed = useCallback((n) => {
    if (dimmedNodes.has(n.id)) return true
    if (dimAuthorized && n.authorized) return true
    if (dimAllGroups) return true  // Dim ALL nodes (chains, ungrouped, everything)
    if (n.ssid && dimmedSsids.has(n.ssid)) return true
    // Threat focus: dim everything outside threat + 1-hop neighbors
    if (threatFocus && threatNeighborIds && !threatNeighborIds.has(n.id)) return true
    return false
  }, [dimmedNodes, dimAuthorized, dimmedSsids, dimAllGroups, threatFocus, threatNeighborIds])

  // Should this node show its label without hover?
  const shouldShowLabel = useCallback((n, isHovered) => {
    if (isHovered) return true
    if (!showLabels) return false       // Labels toggled off globally
    if (n.riskScore >= 40) return true   // elevated+
    if (n.alertCount > 0) return true
    return false
  }, [showLabels])

  // ── Empty state ───────────────────────────────────────────────

  if (positioned.length === 0) {
    return (
      <div ref={wrapperRef} className="w-full h-full flex items-center justify-center" style={{ color: 'var(--aegis-muted)' }}>
        <div className="text-center">
          <div className="mb-2" style={{ opacity: 0.3 }}>
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
              <polygon points="12,2 22,8.5 22,15.5 12,22 2,15.5 2,8.5" />
            </svg>
          </div>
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
    <div ref={wrapperRef} className="w-full h-full relative" style={{ background: 'var(--aegis-bg2)' }}
         onContextMenu={e => e.preventDefault()}>
      <MeshToolbar
        canvasW={canvasW} canvasH={canvasH} setViewBox={setViewBox}
        showLegend={showLegend} setShowLegend={setShowLegend}
        showMinimap={showMinimap} setShowMinimap={setShowMinimap}
        threatFocus={threatFocus} setThreatFocus={setThreatFocus}
        showLabels={showLabels} setShowLabels={setShowLabels}
        fitToView={fitToView}
      />

      {showLegend && <MeshLegend edgeTypes={edgeTypes} />}

      {/* Threat summary strip */}
      <ThreatStrip nodes={visibleNodes} onFocusNode={handleFocusNode}
                   dismissedThreats={dismissedThreats}
                   onDismiss={(id) => setDismissedThreats(prev => { const s = new Set(prev); s.add(id); return s })} />

      {/* Top-left info badges */}
      <div className="absolute top-2 left-2 z-10 flex items-center gap-1.5">
        <div className="text-[10px] px-2 py-0.5 rounded"
             style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
          {visibleNodes.length}{hiddenNodes.size > 0 ? `/${positioned.length}` : ''} node{visibleNodes.length !== 1 ? 's' : ''} · {visibleEdges.length} edge{visibleEdges.length !== 1 ? 's' : ''}
        </div>

        {/* Edge type toggles */}
        <EdgeTypeToggles edgeTypes={edgeTypes} hiddenEdgeTypes={hiddenEdgeTypes} setHiddenEdgeTypes={setHiddenEdgeTypes} />

        {/* Dim authorized toggle */}
        <button className="text-[10px] px-2 py-0.5 rounded"
                style={{
                  background: dimAuthorized ? 'var(--aegis-accent-bg)' : 'var(--aegis-bg3)',
                  color: dimAuthorized ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  border: '1px solid var(--aegis-border)', cursor: 'pointer',
                }}
                onClick={() => setDimAuthorized(p => !p)}
                title="Toggle dimming of authorized devices">
          {dimAuthorized ? 'Auth dimmed' : 'Show all'}
        </button>

        {/* Show all hidden */}
        {hiddenNodes.size > 0 && (
          <button className="text-[10px] px-2 py-0.5 rounded"
                  style={{ background: 'var(--aegis-bg3)', color: 'var(--aegis-warning)', border: '1px solid var(--aegis-border)', cursor: 'pointer' }}
                  onClick={handleShowAll}
                  title="Unhide all hidden nodes">
            Show {hiddenNodes.size} hidden
          </button>
        )}

        {/* Pause / freeze toggle */}
        <button className="text-[10px] px-2 py-0.5 rounded"
                style={{
                  background: meshPaused ? 'var(--aegis-warning)' : 'var(--aegis-bg3)',
                  color: meshPaused ? '#000' : 'var(--aegis-muted)',
                  border: `1px solid ${meshPaused ? 'var(--aegis-warning)' : 'var(--aegis-border)'}`,
                  cursor: 'pointer', fontWeight: meshPaused ? 600 : 400,
                }}
                onClick={() => setMeshPaused(p => !p)}
                title={meshPaused ? 'Resume live updates' : 'Freeze graph for analysis'}>
          <span className="inline-flex items-center gap-1">
            {meshPaused ? (
              <svg width="10" height="10" viewBox="0 0 24 24" fill="currentColor"><polygon points="5,3 19,12 5,21" /></svg>
            ) : (
              <svg width="10" height="10" viewBox="0 0 24 24" fill="currentColor"><rect x="4" y="3" width="6" height="18" rx="1" /><rect x="14" y="3" width="6" height="18" rx="1" /></svg>
            )}
            {meshPaused ? 'Resume' : 'Freeze'}
          </span>
        </button>
      </div>

      {/* SSID color legend — clickable to dim SSIDs, draggable + collapsible */}
      {ssidLegendItems.length > 0 && showLegend && (
        <DraggablePanel title="SSID Groups" defaultPos={{ x: 8, y: 160 }}
                        maxBodyHeight={240} style={{ maxWidth: 220 }}>
            {ssidLegendItems.map(item => {
              const isDimmed = dimmedSsids.has(item.ssid)
              return (
                <div key={item.ssid}
                     className="flex items-center gap-2 py-0.5 cursor-pointer"
                     style={{ opacity: isDimmed ? 0.35 : 1 }}
                     title={isDimmed ? `Show ${item.ssid}` : `Dim ${item.ssid}`}
                     onClick={() => {
                       // If undimming an individual SSID, clear the global dim-all flag
                       if (dimAllGroups && dimmedSsids.has(item.ssid)) setDimAllGroups(false)
                       setDimmedSsids(prev => {
                         const next = new Set(prev)
                         next.has(item.ssid) ? next.delete(item.ssid) : next.add(item.ssid)
                         return next
                       })
                     }}>
                  <span style={{
                    width: 10, height: 10, borderRadius: '50%',
                    border: `2px solid ${item.color}`,
                    background: isDimmed ? 'transparent' : item.color,
                    display: 'inline-block', flexShrink: 0,
                  }} />
                  <span className="text-[11px] truncate" style={{ color: 'var(--aegis-text)', maxWidth: 130 }}>
                    {item.ssid}
                  </span>
                  <span className="text-[10px]" style={{ color: 'var(--aegis-muted)', marginLeft: 'auto' }}>
                    {item.count}
                  </span>
                </div>
              )
            })}
            {/* Dim all / Undim all + SSID limit selector */}
            <div className="flex items-center gap-1 mt-1 pt-1" style={{ borderTop: '1px solid var(--aegis-border)' }}>
              <button
                className="text-[9px] px-1.5 py-0.5 rounded"
                style={{
                  background: dimAllGroups ? 'var(--aegis-accent)' : 'transparent',
                  color: dimAllGroups ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  border: 'none', cursor: 'pointer',
                }}
                onPointerDown={e => e.stopPropagation()}
                onClick={e => {
                  e.stopPropagation()
                  const next = !dimAllGroups
                  setDimAllGroups(next)
                  // Also sync the per-SSID dim set
                  setDimmedSsids(next ? new Set(ssidLegendItems.map(i => i.ssid)) : new Set())
                }}
                title={dimAllGroups ? 'Undim all nodes and edges' : 'Dim all nodes and edges'}>
                {dimAllGroups ? 'Undim All' : 'Dim All'}
              </button>
              <span style={{ color: 'var(--aegis-border)', fontSize: 9 }}>|</span>
              <span className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>Show:</span>
              {[0, 5, 10].map(v => (
                <button key={v}
                        className="text-[9px] px-1.5 py-0.5 rounded"
                        style={{
                          background: ssidLimit === v ? 'var(--aegis-accent)' : 'transparent',
                          color: ssidLimit === v ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                          border: 'none', cursor: 'pointer',
                        }}
                        onPointerDown={e => e.stopPropagation()}
                        onClick={e => { e.stopPropagation(); setSsidLimit(v) }}>
                  {v === 0 ? 'All' : `Top ${v}`}
                </button>
              ))}
            </div>
        </DraggablePanel>
      )}

      {showMinimap && (
        <MeshMinimap
          positioned={visibleNodes} edges={visibleEdges} nodeMap={nodeMap}
          vb={vb} fullExtent={fullExtent} onMinimapClick={handleMinimapClick}
        />
      )}

      {/* Context menu portal */}
      {ctxMenu && (
        <NodeContextMenu
          x={ctxMenu.x} y={ctxMenu.y}
          nodeId={ctxMenu.nodeId} nodeData={ctxMenu.nodeData}
          onClose={() => setCtxMenu(null)}
          onDim={handleDimNode}
          onHide={handleHideNode}
          onDimSSID={handleDimSSID}
          onHideSSID={handleHideSSID}
          onInvestigate={handleInvestigate}
          onAuthorize={handleAuthorize}
          onHunt={(mac, nodeData) => {
            const { quickHunt } = useHuntStore.getState()
            useUIStore.getState().enterHunt(mac)
            quickHunt({
              mac,
              channel: nodeData?.channel || 0,
              vendor: nodeData?.vendor || '',
              ssid: nodeData?.ssid || '',
            })
          }}
        />
      )}

      {/* Frozen overlay indicator */}
      {meshPaused && (
        <div className="absolute bottom-3 left-1/2 -translate-x-1/2 z-10 text-[10px] px-3 py-1 rounded-full"
             style={{
               background: 'var(--aegis-warning)', color: '#000',
               fontWeight: 600, opacity: 0.85,
               pointerEvents: 'none',
             }}>
          <span className="inline-flex items-center gap-1">
            <svg width="10" height="10" viewBox="0 0 24 24" fill="currentColor"><rect x="4" y="3" width="6" height="18" rx="1" /><rect x="14" y="3" width="6" height="18" rx="1" /></svg>
            FROZEN — interact freely, data paused
          </span>
        </div>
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

        {/* SSID group boxes removed — replaced by per-node color rings */}

        {/* Edges */}
        {visibleEdges.map((e, i) => {
          const s = nodeMap[e.source]
          const t = nodeMap[e.target]
          if (!s || !t) return null
          const isHovered = hoveredEdge === i
          const eitherDimmed = isNodeDimmed(s) || isNodeDimmed(t)
          // Confidence-scaled rendering: wider range for visibility
          const conf = e.confidence ?? 0.5
          const baseWidth = 1 + conf * 4     // 1.0 at conf=0 → 5.0 at conf=1
          const baseOpacity = 0.15 + conf * 0.55  // 0.15 at conf=0 → 0.70 at conf=1
          const dash = EDGE_DASH[e.type] || 'none'
          return (
            <g key={`edge-${i}`}>
              <line
                x1={s.x} y1={s.y} x2={t.x} y2={t.y}
                stroke={EDGE_COLORS[e.type] || 'var(--aegis-muted)'}
                strokeWidth={isHovered ? baseWidth + 1.5 : baseWidth}
                strokeDasharray={dash}
                opacity={isHovered ? 0.9 : eitherDimmed ? 0.08 : baseOpacity}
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
                const confLabel = conf > 0 ? ` (${Math.round(conf * 100)}%)` : ''
                return (
                  <g>
                    <rect x={mid.x - 32} y={mid.y - 8} width="64" height="14" rx="3"
                          fill="var(--aegis-bg2)" stroke={EDGE_COLORS[e.type]} strokeWidth="0.5" />
                    <text x={mid.x} y={mid.y + 3} textAnchor="middle"
                          fontSize="8" fontWeight="600" fill={EDGE_COLORS[e.type]}>
                      {EDGE_LABELS[e.type] || e.type}{confLabel}
                    </text>
                  </g>
                )
              })()}
            </g>
          )
        })}

        {/* Nodes */}
        {visibleNodes.map(n => {
          const isHovered = hoveredNode === n.id
          const isDimmed = isNodeDimmed(n)
          const label = n.vendor && n.vendor !== 'Unknown' ? n.vendor : n.id
          const shortLabel = label.length > 18 ? label.slice(0, 16) + '\u2026' : label
          const showLabel = shouldShowLabel(n, isHovered)

          // Risk-based coloring: authorized+normal → green, else risk level color
          const nodeColor = n.authorized && n.riskLevel === 'normal'
            ? 'var(--aegis-success)'
            : riskColor(n.riskLevel)

          // Dynamic radius based on risk score
          const r = nodeRadius(n.riskScore)
          const labelY = r + 8

          // SSID color ring
          const ssidRingColor = n.ssid && !/^hidden$/i.test(n.ssid) && !n.ssid.startsWith('<')
            ? ssidColor(n.ssid) : null

          return (
            <g key={n.id} className="mesh-node-group" data-node-id={n.id}
               style={{ cursor: 'grab' }}>
              {/* SSID membership ring — subtle outer halo */}
              {ssidRingColor && (
                <circle cx={n.x} cy={n.y} r={r + 5}
                        fill="none" stroke={ssidRingColor}
                        strokeWidth="2.5" strokeDasharray="4 2"
                        opacity={isDimmed ? 0.12 : 0.55}
                        style={{ transition: 'opacity 0.15s' }} />
              )}
              {/* Hover ring */}
              {isHovered && (
                <circle cx={n.x} cy={n.y} r={r + 4}
                        fill="none" stroke={nodeColor} strokeWidth="1.5"
                        opacity="0.4" />
              )}
              {/* Alert pulse ring for nodes with active alerts */}
              {n.alertCount > 0 && (
                <circle cx={n.x} cy={n.y} r={r + 6}
                        fill="none" stroke={RISK_COLORS.critical} strokeWidth="1"
                        opacity="0.5">
                  <animate attributeName="r" from={r + 3} to={r + 10} dur="1.5s" repeatCount="indefinite" />
                  <animate attributeName="opacity" from="0.5" to="0" dur="1.5s" repeatCount="indefinite" />
                </circle>
              )}
              {/* Main node circle */}
              <circle cx={n.x} cy={n.y} r={r}
                      fill={nodeColor}
                      fillOpacity={isDimmed ? 0.15 : isHovered ? 1 : 0.8}
                      stroke={isDimmed ? 'var(--aegis-border)' : 'var(--aegis-bg)'}
                      strokeWidth="2.5"
                      onMouseDown={(e) => handleNodeMouseDown(e, n.id)}
                      onClick={(e) => handleNodeClick(e, n.id)}
                      onContextMenu={(e) => handleNodeContextMenu(e, n.id)}
                      onMouseEnter={() => setHoveredNode(n.id)}
                      onMouseLeave={() => setHoveredNode(null)}
                      style={{ cursor: 'grab', transition: 'fill-opacity 0.15s, r 0.3s' }}
              />
              {/* Gateway indicator — diamond badge for likely gateways */}
              {n.gatewayScore >= 0.6 && (
                <g pointerEvents="none" opacity={isDimmed ? 0.2 : 0.85}>
                  <polygon
                    points={`${n.x},${n.y - r - 8} ${n.x + 5},${n.y - r - 3} ${n.x},${n.y - r + 2} ${n.x - 5},${n.y - r - 3}`}
                    fill={n.gatewayScore >= 0.9 ? '#facc15' : '#94a3b8'}
                    stroke="var(--aegis-bg)" strokeWidth="1"
                  />
                  <title>Gateway likelihood: {Math.round(n.gatewayScore * 100)}%</title>
                </g>
              )}
              {/* Risk score inside node for elevated+ */}
              {n.riskScore >= 40 && (
                <text x={n.x} y={n.y + 3.5} textAnchor="middle"
                      fill="#fff" fontSize={r > 18 ? '9' : '7'} fontWeight="700"
                      pointerEvents="none">
                  {n.riskScore}
                </text>
              )}
              {/* Vendor/label — only show for threat nodes or on hover */}
              {showLabel && (
                <>
                  <text x={n.x} y={n.y + labelY} textAnchor="middle"
                        fill="var(--aegis-text)" fontSize="9" fontWeight="500"
                        pointerEvents="none" opacity={isDimmed ? 0.2 : isHovered ? 1 : 0.8}>
                    {shortLabel}
                  </text>
                  <text x={n.x} y={n.y + labelY + 11} textAnchor="middle"
                        fill="var(--aegis-muted)" fontSize="7.5"
                        pointerEvents="none" opacity={isDimmed ? 0.15 : 0.6}>
                    {n.id}
                  </text>
                </>
              )}
              {/* SSID on hover */}
              {n.ssid && n.ssid !== label && isHovered && (
                <text x={n.x} y={n.y - r - 6} textAnchor="middle"
                      fill="var(--aegis-accent)" fontSize="8" fontWeight="500"
                      pointerEvents="none">
                  {n.ssid}
                </text>
              )}
              {/* Gateway score in hover tooltip */}
              {isHovered && n.gatewayScore > 0 && (
                <text x={n.x} y={n.y - r - (n.ssid && n.ssid !== label ? 16 : 6)}
                      textAnchor="middle" fontSize="7" fontWeight="500"
                      fill={n.gatewayScore >= 0.9 ? '#facc15' : '#94a3b8'}
                      pointerEvents="none">
                  GW: {Math.round(n.gatewayScore * 100)}%
                </text>
              )}
              {/* Risk factors tooltip on hover */}
              {isHovered && n.riskFactors && n.riskFactors.length > 0 && (
                <g>
                  <rect x={n.x + r + 8} y={n.y - 20}
                        width={Math.max(120, Math.min(180, n.riskFactors.slice(0, 3).join(', ').length * 4.5 + 20))}
                        height={14 + Math.min(n.riskFactors.length, 3) * 12}
                        rx="4" fill="var(--aegis-bg2)" fillOpacity="0.95"
                        stroke="var(--aegis-border)" strokeWidth="0.5" />
                  <text x={n.x + r + 14} y={n.y - 9}
                        fontSize="8" fontWeight="600" fill={nodeColor}>
                    Risk Factors
                  </text>
                  {n.riskFactors.slice(0, 3).map((f, fi) => (
                    <text key={fi} x={n.x + r + 14} y={n.y - 9 + (fi + 1) * 12}
                          fontSize="7" fill="var(--aegis-text)" opacity="0.8">
                      • {typeof f === 'string' ? f : f.reason || f.name || f.factor || `${f.points}pts`}
                    </text>
                  ))}
                </g>
              )}
            </g>
          )
        })}
      </svg>
    </div>
  )
}
