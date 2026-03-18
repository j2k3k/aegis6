import { useState } from 'react'
import { HardwarePanel } from './HardwarePanel'
import { RulesEngine } from './RulesEngine'
import { ServiceHealth } from './ServiceHealth'
import { OuiPanel } from './OuiPanel'
import { DiscoveryScan } from './DiscoveryScan'
import { BtrpaControls } from './BtrpaControls'
import { SettingsPanel } from './SettingsPanel'
import { SetupWizard } from './SetupWizard'
import { useSystemStore } from '../../stores/systemStore'

const TABS = [
  { key: 'hardware', label: 'Hardware' },
  { key: 'rules', label: 'Rules' },
  { key: 'services', label: 'Services' },
  { key: 'oui', label: 'OUI' },
  { key: 'discovery', label: 'Discovery' },
  { key: 'btrpa', label: 'btrpa' },
  { key: 'settings', label: 'Settings' },
  { key: 'setup', label: 'Setup' },
]

export function SystemTray() {
  const [activeTab, setActiveTab] = useState('hardware')
  const toggleSystemTray = useSystemStore(s => s.toggleSystemTray)

  const renderPanel = () => {
    switch (activeTab) {
      case 'hardware': return <HardwarePanel />
      case 'rules': return <RulesEngine />
      case 'services': return <ServiceHealth />
      case 'oui': return <OuiPanel />
      case 'discovery': return <DiscoveryScan />
      case 'btrpa': return <BtrpaControls />
      case 'settings': return <SettingsPanel />
      case 'setup': return <SetupWizard />
      default: return null
    }
  }

  return (
    <div className="border-t" style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg2)', height: '280px' }}>
      {/* Tab bar */}
      <div className="flex items-center border-b px-2" style={{ borderColor: 'var(--aegis-border)', background: 'var(--aegis-bg3)' }}>
        {TABS.map(t => (
          <button key={t.key}
                  onClick={() => setActiveTab(t.key)}
                  className="px-3 py-1.5 text-[11px] font-medium border-b-2"
                  style={{
                    borderColor: activeTab === t.key ? 'var(--aegis-accent)' : 'transparent',
                    color: activeTab === t.key ? 'var(--aegis-accent)' : 'var(--aegis-muted)',
                  }}>
            {t.label}
          </button>
        ))}
        <div className="flex-1" />
        <button onClick={toggleSystemTray}
                className="px-2 py-1 text-xs"
                style={{ color: 'var(--aegis-muted)' }}>
          ✕
        </button>
      </div>

      {/* Panel content */}
      <div className="overflow-auto" style={{ height: 'calc(100% - 36px)' }}>
        {renderPanel()}
      </div>
    </div>
  )
}
