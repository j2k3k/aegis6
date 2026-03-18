import { create } from 'zustand'

export const useSystemStore = create((set) => ({
  connected: false,
  status: null,
  services: {},
  theme: localStorage.getItem('aegis-theme') || 'dark',
  operator: localStorage.getItem('aegis-operator') || '',
  systemTrayOpen: false,

  setConnected: (v) => set({ connected: v }),
  setStatus: (data) => set({ status: data }),
  setServices: (data) => set({ services: data }),

  setTheme: (t) => {
    localStorage.setItem('aegis-theme', t)
    document.documentElement.setAttribute('data-theme', t)
    set({ theme: t })
  },

  setOperator: (name) => {
    localStorage.setItem('aegis-operator', name)
    fetch('/api/auth/set_operator', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    })
    set({ operator: name })
  },

  toggleSystemTray: () => set((s) => ({ systemTrayOpen: !s.systemTrayOpen })),
}))
