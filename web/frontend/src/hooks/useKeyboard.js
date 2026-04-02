import { useEffect } from 'react'
import { useUIStore, MODES } from '../stores/uiStore'
import { useDeviceStore } from '../stores/deviceStore'
import { useEventStore } from '../stores/eventStore'

/**
 * Centralized keyboard shortcut registry.
 * Replaces scattered event listeners across App.jsx and CommandBar.
 *
 * Shortcuts:
 *   Cmd+K     - Focus search / command palette
 *   Escape    - Close settings > go back in investigate > return to monitor
 *   1         - Switch to Monitor mode
 *   Ctrl+,    - Toggle settings drawer
 */
export function useKeyboard() {
  const mode = useUIStore(s => s.mode)
  const settingsOpen = useUIStore(s => s.settingsOpen)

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

      // Ctrl+, -- toggle settings
      if (e.ctrlKey && e.key === ',') {
        e.preventDefault()
        const ui = useUIStore.getState()
        ui.settingsOpen ? ui.closeSettings() : ui.openSettings()
        return
      }

      // Escape -- close layers from top to bottom
      if (e.key === 'Escape') {
        if (inInput) { e.target.blur(); return }
        const ui = useUIStore.getState()
        if (ui.settingsOpen) { ui.closeSettings(); return }
        if (ui.mode === MODES.HUNT) { ui.exitHunt(); return }
        if (ui.mode === MODES.INVESTIGATE) { ui.goBack(); return }
        // In monitor: clear selection
        useDeviceStore.getState().selectDevice(null)
        useDeviceStore.getState().setSearchQuery('')
        useEventStore.getState().setSelectedMacFilter(null)
        return
      }

      // Don't handle shortcuts while typing
      if (inInput) return

      // 1 -- go to Monitor
      if (e.key === '1') {
        useUIStore.getState().enterMonitor()
        return
      }
    }

    window.addEventListener('keydown', handleKey)
    return () => window.removeEventListener('keydown', handleKey)
  }, [mode, settingsOpen])
}
