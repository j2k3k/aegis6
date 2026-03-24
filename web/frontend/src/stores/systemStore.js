import { create } from 'zustand'
import { apiFetch } from '../hooks/useApi'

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

  setOperator: async (name) => {
    try { localStorage.setItem('aegis-operator', name) } catch { /* private browsing */ }
    set({ operator: name })
    // Persist to server — non-blocking but with proper error handling
    const result = await apiFetch('/api/auth/set_operator', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    }, { retries: 1 })
    if (result === null) {
      console.warn('[systemStore] operator name saved locally but server sync failed')
    }
  },

  toggleSystemTray: () => set((s) => ({ systemTrayOpen: !s.systemTrayOpen })),
}))
