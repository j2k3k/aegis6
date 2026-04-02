import { useEffect, useCallback } from 'react'
import { useUIStore } from '../../stores/uiStore'
import { HardwarePanel } from './HardwarePanel'
import { RulesEngine } from './RulesEngine'
import { ThresholdsPanel } from './ThresholdsPanel'
import { ServiceHealth } from './ServiceHealth'
import { DiscoveryScan } from './DiscoveryScan'
import { DebugPanel } from './DebugPanel'

const TABS = [
  { id: 'hardware', label: 'Hardware' },
  { id: 'rules', label: 'Rules' },
  { id: 'thresholds', label: 'Thresholds' },
  { id: 'services', label: 'Services' },
  { id: 'discovery', label: 'Discovery' },
  { id: 'debug', label: 'Debug' },
]

/**
 * SettingsDrawer: slides in from the right edge, 400px wide.
 * Replaces the old SystemTray with 6 focused tabs.
 */
export function SettingsDrawer() {
  const tab = useUIStore(s => s.settingsTab)
  const openSettings = useUIStore(s => s.openSettings)
  const close = useUIStore(s => s.closeSettings)

  // Close on Escape (handled by useKeyboard, but also close on backdrop click)
  const handleBackdropClick = useCallback((e) => {
    if (e.target === e.currentTarget) close()
  }, [close])

  // Trap focus inside drawer when open
  useEffect(() => {
    const prev = document.activeElement
    return () => { if (prev instanceof HTMLElement) prev.focus() }
  }, [])

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      onClick={handleBackdropClick}
      role="dialog"
      aria-modal="true"
      aria-label="Settings"
    >
      {/* Backdrop */}
      <div className="absolute inset-0" style={{ background: 'rgba(0,0,0,0.4)' }} />

      {/* Drawer panel */}
      <div
        className="relative flex flex-col h-full overflow-hidden"
        style={{
          width: 400,
          maxWidth: '90vw',
          background: 'var(--aegis-bg2)',
          borderLeft: '1px solid var(--aegis-border)',
        }}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b shrink-0"
             style={{ borderColor: 'var(--aegis-border)' }}>
          <span className="text-sm font-bold" style={{ color: 'var(--aegis-text)' }}>Settings</span>
          <button
            onClick={close}
            className="px-2 py-1 rounded text-xs font-medium"
            style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}
            aria-label="Close settings"
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M18 6L6 18M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Tabs */}
        <div className="flex gap-0 border-b shrink-0 overflow-x-auto"
             style={{ borderColor: 'var(--aegis-border)' }}
             role="tablist">
          {TABS.map(t => (
            <button
              key={t.id}
              role="tab"
              aria-selected={tab === t.id}
              className="px-3 py-2 text-xs font-medium shrink-0"
              style={{
                color: tab === t.id ? 'var(--aegis-text)' : 'var(--aegis-muted)',
                borderBottom: tab === t.id ? '2px solid var(--aegis-accent)' : '2px solid transparent',
                background: 'transparent',
              }}
              onClick={() => openSettings(t.id)}
            >
              {t.label}
            </button>
          ))}
        </div>

        {/* Content */}
        <div className="flex-1 overflow-auto p-4" role="tabpanel">
          {tab === 'hardware' && <HardwarePanel />}
          {tab === 'rules' && <RulesEngine />}
          {tab === 'thresholds' && <ThresholdsPanel />}
          {tab === 'services' && <ServiceHealth />}
          {tab === 'discovery' && <DiscoveryScan />}
          {tab === 'debug' && <DebugPanel />}
        </div>
      </div>
    </div>
  )
}
