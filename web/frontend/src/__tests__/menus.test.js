import { describe, it, expect, vi } from 'vitest'
import { getContextMenuItems } from '../components/DevicePanel/DeviceTableContextMenu'
import { getAlertMenuItems, getNoteMenuItems, getMenuItems } from '../components/Timeline/EventCardMenus'

// Mock showToast
vi.mock('../components/ActionToast', () => ({
  showToast: vi.fn(),
}))
vi.mock('../../hooks/useApi', () => ({
  apiFetch: vi.fn(),
}))

describe('DeviceTableContextMenu', () => {
  const mockDeps = {
    device: { bssid: 'AA:BB:CC:DD:EE:FF', ssid: 'TestNet', authorized: false, isMuted: false },
    selectDevice: vi.fn(),
    setSelectedMacFilter: vi.fn(),
    toggleAuthorize: vi.fn(),
    toggleMuteSsid: vi.fn(),
    handleMuteOui: vi.fn(),
  }

  it('returns array of menu items', () => {
    const items = getContextMenuItems(mockDeps)
    expect(Array.isArray(items)).toBe(true)
    expect(items.length).toBeGreaterThan(5)
  })

  it('includes View Detail, Hunt Mode, Copy MAC', () => {
    const items = getContextMenuItems(mockDeps)
    const labels = items.filter(i => !i.divider).map(i => i.label)
    expect(labels).toContain('View Detail')
    expect(labels).toContain('Hunt Mode')
    expect(labels).toContain('Copy MAC')
  })

  it('shows Authorize when not authorized', () => {
    const items = getContextMenuItems(mockDeps)
    const auth = items.find(i => i.label === 'Authorize')
    expect(auth).toBeDefined()
  })

  it('shows Unauthorize when authorized', () => {
    const items = getContextMenuItems({
      ...mockDeps,
      device: { ...mockDeps.device, authorized: true },
    })
    const auth = items.find(i => i.label === 'Unauthorize')
    expect(auth).toBeDefined()
  })

  it('hides Mute SSID when no SSID', () => {
    const items = getContextMenuItems({
      ...mockDeps,
      device: { ...mockDeps.device, ssid: '<hidden>' },
    })
    const mute = items.find(i => i.label && i.label.includes('Mute SSID'))
    expect(mute.hidden).toBe(true)
  })

  it('shows Unmute when already muted', () => {
    const items = getContextMenuItems({
      ...mockDeps,
      device: { ...mockDeps.device, isMuted: true },
    })
    const mute = items.find(i => i.label === 'Unmute SSID')
    expect(mute).toBeDefined()
  })
})

describe('EventCardMenus', () => {
  describe('getAlertMenuItems', () => {
    it('returns items for alert events', () => {
      const items = getAlertMenuItems({
        event: { bssid: 'AA:BB:CC:DD:EE:FF', anomaly_type: 'EVIL_TWIN' },
        selectDevice: vi.fn(),
        setSelectedMacFilter: vi.fn(),
        toggleAuthorize: vi.fn(),
        toggleMuteSsid: vi.fn(),
      })
      const labels = items.filter(i => !i.divider).map(i => i.label)
      expect(labels).toContain('View Device')
      expect(labels).toContain('Authorize Device')
      expect(labels).toContain('Resolve Alert')
      expect(labels).toContain('Copy MAC')
    })

    it('disables items when no bssid', () => {
      const items = getAlertMenuItems({
        event: {},
        selectDevice: vi.fn(),
        setSelectedMacFilter: vi.fn(),
        toggleAuthorize: vi.fn(),
        toggleMuteSsid: vi.fn(),
      })
      const viewDev = items.find(i => i.label === 'View Device')
      expect(viewDev.disabled).toBe(true)
    })
  })

  describe('getNoteMenuItems', () => {
    it('returns edit, delete, copy items', () => {
      const items = getNoteMenuItems({
        onEdit: vi.fn(),
        onDelete: vi.fn(),
        noteText: 'test note',
      })
      const labels = items.filter(i => !i.divider).map(i => i.label)
      expect(labels).toContain('Edit Note')
      expect(labels).toContain('Delete Note')
      expect(labels).toContain('Copy Text')
    })

    it('marks Delete as danger', () => {
      const items = getNoteMenuItems({ onEdit: vi.fn(), onDelete: vi.fn(), noteText: '' })
      const del = items.find(i => i.label === 'Delete Note')
      expect(del.danger).toBe(true)
    })
  })

  describe('getMenuItems', () => {
    it('delegates alert events to getAlertMenuItems', () => {
      const items = getMenuItems({
        event: { eventType: 'alert', bssid: 'AA:BB' },
        selectDevice: vi.fn(),
        setSelectedMacFilter: vi.fn(),
        toggleAuthorize: vi.fn(),
        toggleMuteSsid: vi.fn(),
        onEdit: vi.fn(),
        onDelete: vi.fn(),
      })
      expect(items.some(i => i.label === 'View Device')).toBe(true)
    })

    it('delegates note events to getNoteMenuItems', () => {
      const items = getMenuItems({
        event: { eventType: 'note', note: 'hi' },
        selectDevice: vi.fn(),
        setSelectedMacFilter: vi.fn(),
        toggleAuthorize: vi.fn(),
        toggleMuteSsid: vi.fn(),
        onEdit: vi.fn(),
        onDelete: vi.fn(),
      })
      expect(items.some(i => i.label === 'Edit Note')).toBe(true)
    })

    it('returns Copy Details for other event types', () => {
      const items = getMenuItems({
        event: { eventType: 'p2p', details: 'test' },
        selectDevice: vi.fn(),
        setSelectedMacFilter: vi.fn(),
        toggleAuthorize: vi.fn(),
        toggleMuteSsid: vi.fn(),
        onEdit: vi.fn(),
        onDelete: vi.fn(),
      })
      expect(items[0].label).toBe('Copy Details')
    })
  })
})
