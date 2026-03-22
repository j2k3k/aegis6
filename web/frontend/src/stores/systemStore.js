import { create } from 'zustand'

export const useSystemStore = create((set) => ({
  connected: false,
  status: null,
  services: {},
  theme: (() => { try { return localStorage.getItem('aegis-theme') || 'dark' } catch { return 'dark' } })(),
  operator: (() => { try { return localStorage.getItem('aegis-operator') || '' } catch { return '' } })(),
  systemTrayOpen: false,
  systemTrayTab: null,

  setConnected: (v) => set({ connected: v }),
  setStatus: (data) => {
    // Auto-open setup wizard on first run
    const state = useSystemStore.getState()
    if (data && data.setup_complete === false && !state._setupPrompted) {
      set({ status: data, systemTrayOpen: true, systemTrayTab: 'setup', _setupPrompted: true })
      return
    }
    set({ status: data })
  },
  setServices: (data) => set({ services: data }),

  setTheme: (t) => {
    try { localStorage.setItem('aegis-theme', t) } catch { /* private browsing */ }
    document.documentElement.setAttribute('data-theme', t)
    set({ theme: t })
  },

  setOperator: (name) => {
    try { localStorage.setItem('aegis-operator', name) } catch { /* private browsing */ }
    try {
      fetch('/api/auth/set_operator', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name }),
      }).catch(err => {
        console.error('[systemStore] set operator failed:', err.message)
      })
    } catch (err) {
      console.error('[systemStore] set operator exception:', err.message)
    }
    set({ operator: name })
  },

  toggleSystemTray: () => set((s) => ({ systemTrayOpen: !s.systemTrayOpen })),
}))
