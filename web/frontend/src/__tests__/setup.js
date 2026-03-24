import '@testing-library/jest-dom'

// Mock localStorage
const store = {}
global.localStorage = {
  getItem: (key) => store[key] ?? null,
  setItem: (key, val) => { store[key] = String(val) },
  removeItem: (key) => { delete store[key] },
  clear: () => { Object.keys(store).forEach(k => delete store[k]) },
}

// Mock clipboard
global.navigator.clipboard = { writeText: vi.fn().mockResolvedValue(undefined) }
