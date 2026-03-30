import { useEffect, useRef } from 'react'
import { IconCheck, IconX, IconEdit, IconMusicNote, IconMusicOff } from './Icons'

/**
 * Reusable positioned context menu.
 * Usage:
 *   <ContextMenu x={x} y={y} onClose={close} items={[
 *     { label: 'Authorize', icon: 'check', onClick: fn },
 *     { divider: true },
 *     { label: 'Copy MAC', icon: '⎘', onClick: fn },
 *   ]} />
 */
const iconMap = {
  check: <IconCheck size={12} />,
  x: <IconX size={12} />,
  edit: <IconEdit size={12} />,
  mute: <IconMusicOff size={12} />,
  music: <IconMusicNote size={12} />,
}

export function ContextMenu({ x, y, items, onClose }) {
  const ref = useRef(null)

  useEffect(() => {
    const handler = (e) => {
      if (ref.current && !ref.current.contains(e.target)) onClose()
    }
    const escHandler = (e) => { if (e.key === 'Escape') onClose() }
    document.addEventListener('mousedown', handler)
    document.addEventListener('keydown', escHandler)
    // Also close on scroll
    document.addEventListener('scroll', onClose, true)
    return () => {
      document.removeEventListener('mousedown', handler)
      document.removeEventListener('keydown', escHandler)
      document.removeEventListener('scroll', onClose, true)
    }
  }, [onClose])

  // Adjust position to keep menu in viewport
  useEffect(() => {
    if (!ref.current) return
    const rect = ref.current.getBoundingClientRect()
    const vw = window.innerWidth
    const vh = window.innerHeight
    if (rect.right > vw) ref.current.style.left = `${x - rect.width}px`
    if (rect.bottom > vh) ref.current.style.top = `${y - rect.height}px`
  }, [x, y])

  return (
    <div ref={ref}
         className="fixed z-[9999] py-1 rounded shadow-xl border text-xs min-w-[180px]"
         style={{
           left: x,
           top: y,
           background: 'var(--aegis-bg2)',
           borderColor: 'var(--aegis-border)',
           animation: 'fadeIn 0.1s ease-out',
         }}>
      {items.map((item, i) => {
        if (item.divider) {
          return <div key={i} className="my-1 border-t" style={{ borderColor: 'var(--aegis-border)' }} />
        }
        if (item.hidden) return null
        return (
          <button key={i}
                  onClick={(e) => { e.stopPropagation(); item.onClick?.(); onClose() }}
                  disabled={item.disabled}
                  className="flex items-center gap-2 w-full px-3 py-1.5 text-left hover:opacity-80 transition-opacity disabled:opacity-30"
                  style={{
                    color: item.danger ? 'var(--aegis-danger)' : item.active ? 'var(--aegis-success)' : 'var(--aegis-text)',
                    background: 'transparent',
                  }}>
            {item.icon && (
              <span className="w-4 text-center shrink-0">
                {iconMap[item.icon] || item.icon}
              </span>
            )}
            <span className="flex-1">{item.label}</span>
            {item.shortcut && (
              <span className="text-[9px] ml-2" style={{ color: 'var(--aegis-muted)' }}>{item.shortcut}</span>
            )}
          </button>
        )
      })}
    </div>
  )
}
