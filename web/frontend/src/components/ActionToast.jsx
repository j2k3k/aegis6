import { create } from 'zustand'
import { useEffect } from 'react'
import { IconCheck, IconX, IconWarning, IconInfo } from './Icons'

// Simple toast store — import showToast anywhere
export const useToastStore = create((set) => ({
  toasts: [],
  addToast: (msg, type = 'success') => {
    const id = Date.now() + Math.random()
    set((s) => ({ toasts: [...s.toasts, { id, msg, type }].slice(-4) }))
    setTimeout(() => {
      set((s) => ({ toasts: s.toasts.filter(t => t.id !== id) }))
    }, 3000)
  },
  removeToast: (id) => set((s) => ({ toasts: s.toasts.filter(t => t.id !== id) })),
}))

export function showToast(msg, type = 'success') {
  useToastStore.getState().addToast(msg, type)
}

const TYPE_COLORS = {
  success: 'var(--aegis-success)',
  error: 'var(--aegis-danger)',
  info: 'var(--aegis-accent)',
  warning: 'var(--aegis-warning)',
}

export function ActionToast() {
  const toasts = useToastStore(s => s.toasts)
  const removeToast = useToastStore(s => s.removeToast)

  if (toasts.length === 0) return null

  return (
    <div className="fixed bottom-4 right-4 z-[10001] flex flex-col gap-2" style={{ pointerEvents: 'auto' }}>
      {toasts.map(t => (
        <div key={t.id}
             onClick={() => removeToast(t.id)}
             className="flex items-center gap-2 px-3 py-2 rounded shadow-lg cursor-pointer text-xs font-medium border"
             style={{
               background: 'var(--aegis-bg2)',
               borderColor: TYPE_COLORS[t.type] || TYPE_COLORS.success,
               borderLeftWidth: '3px',
               color: 'var(--aegis-text)',
               minWidth: '200px',
               animation: 'slideIn 0.15s ease-out',
             }}>
          <span className="shrink-0 flex items-center" style={{ color: TYPE_COLORS[t.type] }}>
            {t.type === 'success' && <IconCheck size={14} />}
            {t.type === 'error' && <IconX size={14} />}
            {t.type === 'warning' && <IconWarning size={14} />}
            {t.type === 'info' && <IconInfo size={14} />}
          </span>
          <span>{t.msg}</span>
        </div>
      ))}
    </div>
  )
}
