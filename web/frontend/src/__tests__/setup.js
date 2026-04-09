import '@testing-library/jest-dom'

// Mock localStorage / sessionStorage
const store = {}
const sessionStore = {}
global.localStorage = {
  getItem: (key) => store[key] ?? null,
  setItem: (key, val) => { store[key] = String(val) },
  removeItem: (key) => { delete store[key] },
  clear: () => { Object.keys(store).forEach(k => delete store[k]) },
}
global.sessionStorage = {
  getItem: (key) => sessionStore[key] ?? null,
  setItem: (key, val) => { sessionStore[key] = String(val) },
  removeItem: (key) => { delete sessionStore[key] },
  clear: () => { Object.keys(sessionStore).forEach(k => delete sessionStore[k]) },
}
if (typeof window !== 'undefined') {
  window.localStorage = global.localStorage
  window.sessionStorage = global.sessionStorage
}

// Mock clipboard
global.navigator.clipboard = { writeText: vi.fn().mockResolvedValue(undefined) }
