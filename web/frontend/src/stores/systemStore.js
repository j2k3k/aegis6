import { create } from 'zustand'
import { apiFetch } from '../hooks/useApi'

export const useSystemStore = create((set, get) => ({
  connected: false,
  status: null,
  services: {},
  theme: (() => { try { return localStorage.getItem('aegis-theme') || 'dark' } catch { return 'dark' } })(),
  operator: (() => { try { return localStorage.getItem('aegis-operator') || '' } catch { return '' } })(),
  signalDisplay: (() => { try { return localStorage.getItem('aegis-signal-display') || 'bars' } catch { return 'bars' } })(), // 'bars' | 'dbm'
  showCountryColumn: (() => { try { return localStorage.getItem('aegis-show-country') === 'true' } catch { return false } })(),
  _setupPrompted: false,

  // PCAP replay tracking
  replayStatus: null,       // { running, finished, packets_replayed, total_packets, ... }
  replayComplete: false,     // true once a replay finishes (for summary banner)
  _replayPollTimer: null,

  setConnected: (v) => set({ connected: v }),
  setStatus: (data) => set((s) => {
    const updates = { status: data }
    // Auto-open setup wizard on first status with setup_complete: false
    if (data?.setup_complete === false && !s._setupPrompted) {
      updates._setupPrompted = true
    }
    return updates
  }),
  setServices: (data) => set({ services: data }),

  // Replay status polling (called when PCAP replay starts)
  startReplayPolling: () => {
    const existing = get()._replayPollTimer
    if (existing) clearInterval(existing)
    set({ replayComplete: false, replayStatus: null })
    const timer = setInterval(async () => {
      try {
        const data = await apiFetch('/api/pcap/replay/status', {}, { retries: 0 })
        if (data) {
          set({ replayStatus: data })
          if (data.finished && !data.running) {
            set({ replayComplete: true })
            clearInterval(get()._replayPollTimer)
            set({ _replayPollTimer: null })
          }
        }
      } catch (err) {
        if (import.meta.env.DEV) console.warn('[replay-poll] status fetch failed:', err.message)
      }
    }, 2000)
    set({ _replayPollTimer: timer })
  },
  stopReplayPolling: () => {
    const timer = get()._replayPollTimer
    if (timer) clearInterval(timer)
    set({ _replayPollTimer: null })
  },
  dismissReplayComplete: () => set({ replayComplete: false }),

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
    }, { retries: 1, confirm: true })
    if (result === null) {
      if (import.meta.env.DEV) console.warn('[systemStore] operator name saved locally but server sync failed')
    }
  },

  setSignalDisplay: (mode) => {
    try { localStorage.setItem('aegis-signal-display', mode) } catch { /* private browsing */ }
    set({ signalDisplay: mode })
  },
  toggleSignalDisplay: () => {
    const next = get().signalDisplay === 'bars' ? 'dbm' : 'bars'
    try { localStorage.setItem('aegis-signal-display', next) } catch { /* private browsing */ }
    set({ signalDisplay: next })
  },

  toggleCountryColumn: () => {
    const next = !get().showCountryColumn
    try { localStorage.setItem('aegis-show-country', String(next)) } catch { /* private browsing */ }
    set({ showCountryColumn: next })
  },
}))
