import { useState, useCallback, useRef, useEffect } from 'react'
import { IconX } from '../Icons'
import { HardwarePanel } from './HardwarePanel'
import { RulesEngine } from './RulesEngine'
import { ServiceHealth } from './ServiceHealth'
import { OuiPanel } from './OuiPanel'
import { DiscoveryScan } from './DiscoveryScan'
import { BtrpaControls } from './BtrpaControls'
import { SettingsPanel } from './SettingsPanel'
// Old SetupWizard removed — unified wizard is now in components/SetupWizard.jsx
import { HuntMode } from './HuntMode'
import { DebugPanel } from './DebugPanel'
import { CrossProtocolPanel } from './CrossProtocolPanel'
import { AttackChainPanel } from './AttackChainPanel'
import { ProbeIntelPanel } from './ProbeIntelPanel'
import { BLEClusterPanel } from './BLEClusterPanel'
import { ThresholdsPanel } from './ThresholdsPanel'
import { useSystemStore } from '../../stores/systemStore'

const TABS = [
  { key: 'hardware', label: 'Hardware' },
  { key: 'rules', label: 'Rules' },
  { key: 'hunt', label: 'Hunt' },
  { key: 'services', label: 'Services' },
  { key: 'oui', label: 'OUI' },
  { key: 'discovery', label: 'Discovery' },
  { key: 'btrpa', label: 'btrpa' },
  { key: 'thresholds', label: 'Thresholds' },
  { key: 'settings', label: 'Settings' },
  { key: 'xproto', label: 'X-Proto' },
  { key: 'chains', label: 'Chains' },
  { key: 'probes', label: 'Probes' },
  { key: 'blecluster', label: 'BLE ID' },
  { key: 'debug', label: 'Debug' },
]

export function SystemTray() {
  const [activeTab, setActiveTab] = useState('hardware')
  const [height, setHeight] = useState(280)
  const [poppedOut, setPoppedOut] = useState(false)
  const toggleSystemTray = useSystemStore(s => s.toggleSystemTray)
  const systemTrayTab = useSystemStore(s => s.systemTrayTab)
  const dragging = useRef(false)

  // Allow store to set the active tab (e.g. auto-open setup wizard)
  useEffect(() => {
    if (systemTrayTab) setActiveTab(systemTrayTab)
  }, [systemTrayTab])
  const startY = useRef(0)
  const startH = useRef(0)

  const renderPanel = () => {
    switch (activeTab) {
      case 'hardware': return <HardwarePanel />
      case 'rules': return <RulesEngine />
      case 'hunt': return <HuntMode />
      case 'services': return <ServiceHealth />
      case 'oui': return <OuiPanel />
      case 'discovery': return <DiscoveryScan />
      case 'btrpa': return <BtrpaControls />
      case 'thresholds': return <ThresholdsPanel />
      case 'settings': return <SettingsPanel />
      case 'xproto': return <CrossProtocolPanel />
      case 'chains': return <AttackChainPanel />
      case 'probes': return <ProbeIntelPanel />
      case 'blecluster': return <BLEClusterPanel />
      case 'debug': return <DebugPanel />
      default: return null
    }
  }

  // Vertical resize via drag handle at top
  const onMouseDown = useCallback((e) => {
    e.preventDefault()
    dragging.current = true
    startY.current = e.clientY
    startH.current = height
    document.body.style.cursor = 'row-resize'
    document.body.style.userSelect = 'none'
  }, [height])

  useEffect(() => {
    const onMouseMove = (e) => {
      if (!dragging.current) return
      const delta = startY.current - e.clientY
      const newH = Math.min(window.innerHeight * 0.75, Math.max(120, startH.current + delta))
      setHeight(newH)
    }
    const onMouseUp = () => {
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
  }, [])

  const popOut = () => setPoppedOut(true)
  const popIn = () => setPoppedOut(false)

  const trayContent = (
    <>
      {/* Tab bar */}
      <div className="flex items-center border-b" style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg3)' }}>
        <div className="flex items-center overflow-x-auto px-2" style={{ scrollbarWidth: 'none' }}>
          {TABS.map(t => (
            <button key={t.key}
                    onClick={() => setActiveTab(t.key)}
                    className="px-3 py-1.5 text-[11px] font-medium border-b-2 whitespace-nowrap shrink-0"
                    style={{
                      borderColor: activeTab === t.key ? 'var(--aegis-accent)' : 'transparent',
                      color: activeTab === t.key ? 'var(--aegis-accent)' : 'var(--aegis-muted)',
                    }}>
              {t.label}
            </button>
          ))}
        </div>
        <div className="flex items-center shrink-0 px-1 gap-1">
          {!poppedOut && (
            <button onClick={popOut} title="Pop out"
                    className="px-1.5 py-0.5 text-[10px] rounded"
                    style={{ color: 'var(--aegis-muted)', border: '1px solid var(--aegis-border)' }}>
              ↗
            </button>
          )}
          {poppedOut && (
            <button onClick={popIn} title="Dock back"
                    className="px-1.5 py-0.5 text-[10px] rounded"
                    style={{ color: 'var(--aegis-accent)', border: '1px solid var(--aegis-accent)' }}>
              ↙
            </button>
          )}
          <button onClick={toggleSystemTray}
                  className="px-2 py-1 text-xs flex items-center"
                  style={{ color: 'var(--aegis-muted)' }}>
            <IconX size={14} />
          </button>
        </div>
      </div>

      {/* Panel content */}
      <div className="overflow-auto flex-1">
        {renderPanel()}
      </div>
    </>
  )

  // Popped-out: floating resizable window
  if (poppedOut) {
    return (
      <div style={{
        position: 'fixed', bottom: 16, right: 16,
        width: '700px', height: '500px',
        background: 'var(--aegis-bg2)',
        border: '1px solid var(--aegis-border)',
        borderRadius: '8px',
        boxShadow: '0 8px 32px rgba(0,0,0,0.4)',
        zIndex: 9999,
        display: 'flex', flexDirection: 'column',
        overflow: 'hidden',
        resize: 'both',
      }}>
        {trayContent}
      </div>
    )
  }

  // Docked: bottom panel with resize handle
  return (
    <div className="border-t flex flex-col" style={{
      borderColor: 'var(--aegis-border)',
      background: 'var(--aegis-bg2)',
      height: `${height}px`,
    }}>
      {/* Resize handle */}
      <div onMouseDown={onMouseDown}
           style={{
             height: '5px', cursor: 'row-resize',
             background: 'transparent',
             flexShrink: 0,
           }}
           onMouseEnter={(e) => e.currentTarget.style.background = 'var(--aegis-accent)'}
           onMouseLeave={(e) => e.currentTarget.style.background = 'transparent'}
      />
      {trayContent}
    </div>
  )
}

