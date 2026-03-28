import { useCallback, useRef } from 'react'

export function ResizeHandle({ onResize, containerSelector }) {
  const dragging = useRef(false)

  const onMouseDown = useCallback((e) => {
    e.preventDefault()
    dragging.current = true
    const container = document.querySelector(containerSelector)
    if (!container) return

    const onMouseMove = (e) => {
      if (!dragging.current) return
      const rect = container.getBoundingClientRect()
      const percent = ((e.clientX - rect.left) / rect.width) * 100
      onResize(percent)
    }

    const onMouseUp = () => {
      dragging.current = false
      document.removeEventListener('mousemove', onMouseMove)
      document.removeEventListener('mouseup', onMouseUp)
    }

    document.addEventListener('mousemove', onMouseMove)
    document.addEventListener('mouseup', onMouseUp)
  }, [onResize, containerSelector])

  return <div className="resize-handle" onMouseDown={onMouseDown} />
}
