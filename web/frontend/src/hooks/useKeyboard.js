import { useEffect } from 'react'
import { useUIStore, MODES } from '../stores/uiStore'
import { useDeviceStore } from '../stores/deviceStore'
import { useEventStore } from '../stores/eventStore'

/**
 * Centralized keyboard shortcut registry.
 *
 * Shortcuts:
 *   Cmd+K     - Focus search / command palette
 *   Escape    - Close layers (event drawer > hunt > investigate > dashboard > clear selection)
 *   1         - Switch to Monitor mode
 *   2         - Switch to Investigate mode (if stack exists)
 *   3         - Switch to Hunt mode (if hunt target exists)
 *   4         - Switch to Dashboard mode
 *   Ctrl+,    - Open settings (Dashboard > System)
 */
export function useKeyboard() {
  useEffect(() => {
    function handleKey(e) {
      const ctrl = e.ctrlKey || e.metaKey
      const inInput = e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA'

      // Cmd+K -- focus search (always available)
      if (ctrl && e.key === 'k') {
        e.preventDefault()
        document.getElementById('omni-search')?.focus()
        return
      }

      // Ctrl+, -- open settings (Dashboard > System)
      if (e.ctrlKey && e.key === ',') {
        e.preventDefault()
        useUIStore.getState().openSettings()
        return
      }

      // Escape -- close layers from top to bottom
      if (e.key === 'Escape') {
        if (inInput) { e.target.blur(); return }
        const ui = useUIStore.getState()
        if (ui.eventDrawerOpen) { ui.setEventDrawerOpen(false); return }
        if (ui.mode === MODES.HUNT) { ui.exitHunt(); return }
        if (ui.mode === MODES.INVESTIGATE) { ui.goBack(); return }
        if (ui.mode === MODES.DASHBOARD) { ui.enterMonitor(); return }
        if (ui.mode === MODES.SYSTEM) { ui.enterMonitor(); return }
        // In monitor: clear selection
        useDeviceStore.getState().selectDevice(null)
        useDeviceStore.getState().setSearchQuery('')
        useEventStore.getState().setSelectedMacFilter(null)
        return
      }

      // Don't handle shortcuts while typing
      if (inInput) return

      // 1 -- Monitor
      if (e.key === '1') {
        useUIStore.getState().enterMonitor()
        return
      }

      // 2 -- Investigate (only if stack exists)
      if (e.key === '2') {
        const ui = useUIStore.getState()
        if (ui.investigateStack.length > 0) {
          ui.enterInvestigate(
            ui.investigateStack[ui.investigateStack.length - 1].type,
            ui.investigateStack[ui.investigateStack.length - 1].id,
          )
        }
        return
      }

      // 3 -- Hunt (only if in investigate with a target)
      if (e.key === '3') {
        const ui = useUIStore.getState()
        if (ui.investigateStack.length > 0) {
          ui.enterHunt()
        }
        return
      }

      // 4 -- Dashboard
      if (e.key === '4') {
        useUIStore.getState().enterDashboard()
        return
      }
    }

    window.addEventListener('keydown', handleKey)
    return () => window.removeEventListener('keydown', handleKey)
  }, [])
}
