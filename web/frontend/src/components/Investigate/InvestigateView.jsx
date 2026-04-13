import { useEffect, useRef, useCallback } from 'react'
import { useUIStore } from '../../stores/uiStore'
import { useDeviceStore } from '../../stores/deviceStore'
import { Breadcrumbs } from './Breadcrumbs'
import { EntityHeader } from './EntityHeader'
import { EntityActions } from './EntityActions'
import { OverviewPane } from './OverviewPane'
import { ThreatDetailPane } from './ThreatDetailPane'
import { SignalDetailPane } from './SignalDetailPane'

const TAB_LABELS = {
  overview: 'Overview',
  threat: 'Threat Detail',
  signal: 'Signal Detail',
}

/**
 * InvestigateView: the core of v2.
 * 3 tabs instead of 7. Overview shows everything at a glance.
 * Breadcrumbs + stack navigation for multi-device chaining.
 */
export function InvestigateView() {
  const stack = useUIStore(s => s.investigateStack)
  const activeTab = useUIStore(s => s.investigateTab)
  const setTab = useUIStore(s => s.setInvestigateTab)
  const goBack = useUIStore(s => s.goBack)
  const jumpTo = useUIStore(s => s.jumpTo)
  const enterInvestigate = useUIStore(s => s.enterInvestigate)
  const saveScrollPosition = useUIStore(s => s.saveScrollPosition)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const contentRef = useRef(null)

  const target = stack.length > 0 ? stack[stack.length - 1] : null

  // Fetch device detail when target changes
  useEffect(() => {
    if (target?.id) {
      selectDevice(target.id)
    }
  }, [target?.id, selectDevice])

  // Restore scroll position when returning to a stack entry
  useEffect(() => {
    if (target?.scrollY && contentRef.current) {
      requestAnimationFrame(() => {
        if (contentRef.current) contentRef.current.scrollTop = target.scrollY
      })
    }
  }, [target?.id]) // eslint-disable-line react-hooks/exhaustive-deps -- intentional: restore only on id change, not on every scrollY update

  // Save scroll position before navigating away
  const handleNavigate = useCallback((type, id) => {
    if (contentRef.current) {
      saveScrollPosition(contentRef.current.scrollTop)
    }
    enterInvestigate(type, id)
  }, [enterInvestigate, saveScrollPosition])

  if (!target) {
    return (
      <div className="flex-1 flex items-center justify-center" style={{ color: 'var(--aegis-muted)' }}>
        <div className="text-center">
          <div className="text-sm mb-1">No device selected</div>
          <div className="text-xs">Click a device or alert to investigate</div>
        </div>
      </div>
    )
  }

  return (
    <div className="investigate-view">
      <Breadcrumbs stack={stack} onJump={jumpTo} />
      <EntityHeader target={target} onBack={goBack} />
      <EntityActions target={target} />

      <div className="glow-tabs shrink-0">
        {Object.entries(TAB_LABELS).map(([key, label]) => (
          <button
            key={key}
            className={`glow-tab${activeTab === key ? ' glow-tab--active' : ''}`}
            onClick={() => setTab(key)}
          >
            {label}
          </button>
        ))}
      </div>

      <div className="investigate-content" ref={contentRef}>
        {activeTab === 'overview' && (
          <OverviewPane target={target} onNavigate={handleNavigate} />
        )}
        {activeTab === 'threat' && (
          <ThreatDetailPane target={target} onNavigate={handleNavigate} />
        )}
        {activeTab === 'signal' && (
          <SignalDetailPane target={target} />
        )}
      </div>
    </div>
  )
}
