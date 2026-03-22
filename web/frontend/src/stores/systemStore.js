import { create } from 'zustand'

export const useSystemStore = create((set) => ({
  connected: false,
  status: null,
  services: {},
  theme: localStorage.getItem('aegis-theme') || 'dark',
  operator: localStorage.getItem('aegis-operator') || '',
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
    localStorage.setItem('aegis-theme', t)
    document.documentElement.setAttribute('data-theme', t)
    set({ theme: t })
  },

  setOperator: (name) => {
    localStorage.setItem('aegis-operator', name)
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
