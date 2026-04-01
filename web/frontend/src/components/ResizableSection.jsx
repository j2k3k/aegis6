import { useState, useCallback, useRef, useEffect } from 'react'

/**
 * Collapsible + vertically resizable + maximizable panel section.
 * - Click header to collapse/expand
 * - Drag the top border to resize height
 * - Double-click header to reset height
 * - ⤢ button to maximize into full-viewport overlay
 * - Escape or ⤡ button to restore from maximized
 */
export function ResizableSection({ title, open, onToggle, defaultHeight = 200, minHeight = 100, maxHeight = 600, children }) {
  const [height, setHeight] = useState(defaultHeight)
  const [maximized, setMaximized] = useState(false)
  const dragging = useRef(false)
  const startY = useRef(0)
  const startH = useRef(0)

  const onMouseDown = useCallback((e) => {
    if (maximized) return
    e.preventDefault()
    e.stopPropagation()
    dragging.current = true
    startY.current = e.clientY
    startH.current = height
    document.body.style.cursor = 'row-resize'
    document.body.style.userSelect = 'none'
  }, [height, maximized])

  useEffect(() => {
    const onMouseMove = (e) => {
      if (!dragging.current) return
      const delta = startY.current - e.clientY
      setHeight(Math.min(maxHeight, Math.max(minHeight, startH.current + delta)))
    }
    const onMouseUp = () => {
      if (!dragging.current) return
      dragging.current = false
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
    }
    window.addEventListener('mousemove', onMouseMove)
    window.addEventListener('mouseup', onMouseUp)
    return () => {
      window.removeEventListener('mousemove', onMouseMove)
      window.removeEventListener('mouseup', onMouseUp)
    }
  }, [minHeight, maxHeight])

  // Escape key restores from maximized
  useEffect(() => {
    if (!maximized) return
    const onKey = (e) => {
      if (e.key === 'Escape') {
        e.stopPropagation()
        setMaximized(false)
      }
    }
    window.addEventListener('keydown', onKey, true)
    return () => window.removeEventListener('keydown', onKey, true)
  }, [maximized])

  const headerBar = (isMax) => (
    <div className="flex items-center justify-between px-3 py-1.5 text-xs font-medium shrink-0"
         style={{ color: 'var(--aegis-muted)', background: 'var(--aegis-bg3)', borderBottom: '1px solid var(--aegis-border)' }}>
      <button onClick={isMax ? undefined : onToggle} className="flex items-center gap-1"
              onDoubleClick={() => !isMax && setHeight(defaultHeight)}
              style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', padding: 0, font: 'inherit' }}>
        {!isMax && <span>{open ? '▾' : '▸'}</span>}
        <span>{title}</span>
      </button>
      <div className="flex items-center gap-1">
        {isMax ? (
          <button onClick={() => setMaximized(false)} title="Restore (Esc)"
                  className="px-1.5 py-0.5 rounded text-[10px]"
                  style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
            ⤡
          </button>
        ) : (
          open && (
            <button onClick={(e) => { e.stopPropagation(); setMaximized(true) }} title="Maximize"
                    className="px-1.5 py-0.5 rounded text-[10px]"
                    style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
              ⤢
            </button>
          )
        )}
      </div>
    </div>
  )

  // Maximized: full-viewport overlay
  if (maximized && open) {
    return (
      <>
        {/* Placeholder in layout so parent doesn't shift */}
        <div className="border-t shrink-0" style={{ borderColor: 'var(--aegis-border)' }}>
          {headerBar(false)}
        </div>

        {/* Full-screen overlay */}
        <div style={{
          position: 'fixed', inset: 0,
          zIndex: 9999,
          background: 'var(--aegis-bg)',
          display: 'flex', flexDirection: 'column',
        }}>
          {headerBar(true)}
          <div className="flex-1 overflow-auto">
            {children}
          </div>
        </div>
      </>
    )
  }

  // Normal: collapsible + resizable
  return (
    <div className="border-t shrink-0" style={{ borderColor: 'var(--aegis-border)' }}>
      {headerBar(false)}

      {/* Always render children to preserve state; hide with CSS when collapsed */}
      <div style={{ height: open ? `${height}px` : '0px', position: 'relative', overflow: 'hidden' }}>
        {open && (
          <div onMouseDown={onMouseDown}
               style={{
                 position: 'absolute', top: 0, left: 0, right: 0,
                 height: '4px', cursor: 'row-resize', zIndex: 10,
               }}
               onMouseEnter={(e) => e.currentTarget.style.background = 'var(--aegis-accent)'}
               onMouseLeave={(e) => { if (!dragging.current) e.currentTarget.style.background = 'transparent' }}
          />
        )}
        <div className="overflow-auto" style={{ height: '100%' }}>
          {children}
        </div>
      </div>
    </div>
  )
}
