/**
 * DraggablePanel — a movable, collapsible overlay panel for the mesh graph.
 *
 * Props:
 *   title        – panel header text
 *   defaultPos   – { x, y } initial position (CSS left/bottom)
 *   children     – panel body content
 *   maxBodyHeight – max height of the scrollable body area (default: none)
 *   style        – extra styles for outer container (e.g. maxWidth)
 */
import { useState, useRef, useCallback, useEffect } from 'react'

export function DraggablePanel({ title, defaultPos = { x: 8, y: 8 }, children, maxBodyHeight, style }) {
  const [pos, setPos] = useState(defaultPos)
  const [collapsed, setCollapsed] = useState(false)
  const dragRef = useRef(null)
  const dragging = useRef(false)
  const offset = useRef({ x: 0, y: 0 })

  const onPointerDown = useCallback((e) => {
    if (e.button !== 0) return
    e.preventDefault()
    e.stopPropagation()
    dragging.current = true
    const rect = dragRef.current.getBoundingClientRect()
    const parentRect = dragRef.current.parentElement.getBoundingClientRect()
    offset.current = {
      x: e.clientX - rect.left + parentRect.left,
      y: e.clientY - (parentRect.bottom - rect.bottom) - rect.height,
    }
    document.addEventListener('pointermove', onPointerMove)
    document.addEventListener('pointerup', onPointerUp)
  }, [])

  const onPointerMove = useCallback((e) => {
    if (!dragging.current || !dragRef.current) return
    const parentRect = dragRef.current.parentElement.getBoundingClientRect()
    const panelRect = dragRef.current.getBoundingClientRect()
    let newX = e.clientX - offset.current.x
    let newBottom = parentRect.bottom - e.clientY - offset.current.y - panelRect.height
    newX = Math.max(0, Math.min(newX, parentRect.width - panelRect.width))
    newBottom = Math.max(0, Math.min(newBottom, parentRect.height - panelRect.height))
    setPos({ x: newX, y: newBottom })
  }, [])

  const onPointerUp = useCallback(() => {
    dragging.current = false
    document.removeEventListener('pointermove', onPointerMove)
    document.removeEventListener('pointerup', onPointerUp)
  }, [])

  useEffect(() => {
    return () => {
      document.removeEventListener('pointermove', onPointerMove)
      document.removeEventListener('pointerup', onPointerUp)
    }
  }, [])

  return (
    <div
      ref={dragRef}
      className="absolute z-10 rounded"
      style={{
        left: pos.x,
        bottom: pos.y,
        background: 'var(--aegis-bg2)',
        border: '1px solid var(--aegis-border)',
        opacity: 0.92,
        userSelect: 'none',
        ...style,
      }}
    >
      {/* Drag handle / header */}
      <div
        className="flex items-center px-1.5 py-1 cursor-grab active:cursor-grabbing"
        style={{
          borderBottom: collapsed ? 'none' : '1px solid var(--aegis-border)',
          minHeight: 24,
          background: 'var(--aegis-bg2)',
          borderRadius: collapsed ? '4px' : '4px 4px 0 0',
          gap: 2,
        }}
        onPointerDown={onPointerDown}
      >
        <button
          className="text-[9px] px-1 py-0.5 rounded hover:bg-white/10 shrink-0"
          style={{ color: 'var(--aegis-muted)', background: 'none', border: 'none', cursor: 'pointer', lineHeight: 1 }}
          onPointerDown={(e) => e.stopPropagation()}
          onClick={(e) => { e.stopPropagation(); setCollapsed(c => !c) }}
          title={collapsed ? 'Expand' : 'Collapse'}
        >
          {collapsed ? '▶' : '▼'}
        </button>
        <span className="text-[10px] font-semibold" style={{ color: 'var(--aegis-muted)' }}>
          {title}
        </span>
      </div>
      {/* Body */}
      {!collapsed && (
        <div
          className="px-2 py-1.5 overflow-y-auto"
          style={{ scrollbarWidth: 'thin', ...(maxBodyHeight ? { maxHeight: maxBodyHeight } : {}) }}
        >
          {children}
        </div>
      )}
    </div>
  )
}
