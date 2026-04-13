/**
 * Tests for src/utils/* — pure helpers (no DOM, no React).
 *
 * Targets:
 *   - macLabel.resolveLabel
 *   - wifi.bandLabel
 *   - investigateFilters.filterXxxByMac
 *   - formatTime.firstMac
 *   - threatConstants exports
 */

import { describe, it, expect, beforeEach, vi } from 'vitest'

import { resolveLabel } from '../utils/macLabel'
import { bandLabel } from '../utils/wifi'
import {
  filterChainsByMac, filterLinksByMac, filterClustersByMac,
  filterRotationsByMac, filterAlertsByMac,
} from '../utils/investigateFilters'
import { firstMac } from '../utils/formatTime'
import { SEVERITY_COLORS, TEMPLATE_LABELS } from '../utils/threatConstants'


// ──────────────────────────────────────────────────────────────────
//  resolveLabel
// ──────────────────────────────────────────────────────────────────

describe('resolveLabel', () => {
  it('returns sentinel for empty MAC', () => {
    const r = resolveLabel('', {})
    expect(r.label).toBe('?')
    expect(r.mac).toBe('')
  })

  it('returns short MAC for unknown device', () => {
    const r = resolveLabel('AA:BB:CC:DD:EE:01', {})
    expect(r.short).toBe('DD:EE:01')
    expect(r.label).toBe('DD:EE:01')
    expect(r.vendor).toBeNull()
  })

  it('uses vendor when no name/ssid', () => {
    const history = {
      'AA:BB:CC:DD:EE:01': { vendor: 'Cisco', ssid: '<hidden>' },
    }
    const r = resolveLabel('aa:bb:cc:dd:ee:01', history)
    expect(r.vendor).toBe('Cisco')
    expect(r.label).toBe('Cisco')
    expect(r.ssid).toBeNull()  // hidden is filtered
  })

  it('prefers SSID over vendor', () => {
    const history = {
      'AA:BB:CC:DD:EE:01': { vendor: 'Cisco', ssid: 'CorpNet' },
    }
    const r = resolveLabel('aa:bb:cc:dd:ee:01', history)
    expect(r.label).toBe('CorpNet')
  })

  it('prefers custom_name over SSID', () => {
    const history = {
      'AA:BB:CC:DD:EE:01': {
        vendor: 'Cisco', ssid: 'CorpNet', custom_name: 'Boss Office AP',
      },
    }
    const r = resolveLabel('aa:bb:cc:dd:ee:01', history)
    expect(r.label).toBe('Boss Office AP')
    expect(r.name).toBe('Boss Office AP')
  })

  it('treats Unknown vendor as null', () => {
    const history = {
      'AA:BB:CC:DD:EE:01': { vendor: 'Unknown', ssid: '<hidden>' },
    }
    const r = resolveLabel('aa:bb:cc:dd:ee:01', history)
    expect(r.vendor).toBeNull()
    expect(r.label).toBe('DD:EE:01')  // falls back to short MAC
  })

  it('returns object with all expected keys', () => {
    const r = resolveLabel('AA:BB:CC:DD:EE:01', {})
    for (const key of ['mac', 'short', 'vendor', 'name', 'ssid', 'label']) {
      expect(r).toHaveProperty(key)
    }
  })
})


// ──────────────────────────────────────────────────────────────────
//  bandLabel
// ──────────────────────────────────────────────────────────────────

describe('bandLabel', () => {
  it.each([
    [1, '2.4 GHz'],
    [6, '2.4 GHz'],
    [11, '2.4 GHz'],
    [14, '2.4 GHz'],
    [36, '5 GHz'],
    [44, '5 GHz'],
    [149, '5 GHz'],
    [177, '5 GHz'],
    [181, '6 GHz'],
    [233, '6 GHz'],
  ])('channel %d → %s', (ch, expected) => {
    expect(bandLabel(ch)).toBe(expected)
  })

  it('handles string input', () => {
    expect(bandLabel('6')).toBe('2.4 GHz')
    expect(bandLabel('44')).toBe('5 GHz')
  })

  it('returns -- for null/undefined/empty', () => {
    expect(bandLabel(null)).toBe('--')
    expect(bandLabel(undefined)).toBe('--')
    expect(bandLabel(0)).toBe('--')
    expect(bandLabel('')).toBe('--')
  })

  it('returns -- for non-numeric strings', () => {
    expect(bandLabel('hello')).toBe('--')
  })

  it('returns -- for channels outside known bands', () => {
    expect(bandLabel(15)).toBe('--')  // gap between 2.4 and 5
    expect(bandLabel(31)).toBe('--')
  })
})


// ──────────────────────────────────────────────────────────────────
//  firstMac
// ──────────────────────────────────────────────────────────────────

describe('firstMac', () => {
  it('extracts single MAC', () => {
    expect(firstMac('aa:bb:cc:dd:ee:ff')).toBe('aa:bb:cc:dd:ee:ff')
  })

  it('extracts first MAC from compound BSSID', () => {
    expect(firstMac('aa:bb:cc:dd:ee:01 + 11:22:33:44:55:66')).toBe('aa:bb:cc:dd:ee:01')
  })

  it('returns input when no MAC pattern', () => {
    expect(firstMac('not a mac')).toBe('not a mac')
  })

  it('passes through null/empty', () => {
    expect(firstMac('')).toBe('')
    expect(firstMac(null)).toBeNull()
    expect(firstMac(undefined)).toBeUndefined()
  })
})


// ──────────────────────────────────────────────────────────────────
//  Investigate filters
// ──────────────────────────────────────────────────────────────────

describe('filterChainsByMac', () => {
  it('returns empty for null mac', () => {
    expect(filterChainsByMac({ chains: [{}, {}] }, null)).toEqual([])
  })

  it('returns empty for missing chains', () => {
    expect(filterChainsByMac(null, 'aa:bb')).toEqual([])
    expect(filterChainsByMac({}, 'aa:bb')).toEqual([])
  })

  it('matches by target_bssid', () => {
    const data = { chains: [
      { target_bssid: 'aa:bb', name: 'A' },
      { target_bssid: 'cc:dd', name: 'B' },
    ]}
    expect(filterChainsByMac(data, 'aa:bb')).toHaveLength(1)
  })

  it('matches by bssid alias', () => {
    const data = { chains: [{ bssid: 'aa:bb', name: 'A' }] }
    expect(filterChainsByMac(data, 'aa:bb')).toHaveLength(1)
  })
})

describe('filterLinksByMac', () => {
  it('matches wifi_mac case-insensitively', () => {
    const data = { links: [
      { wifi_mac: 'AA:BB:CC:DD:EE:01', ble_mac: '11:22:33:44:55:66' },
    ]}
    expect(filterLinksByMac(data, 'aa:bb:cc:dd:ee:01')).toHaveLength(1)
  })

  it('matches ble_mac', () => {
    const data = { links: [
      { wifi_mac: 'AA:BB', ble_mac: 'CC:DD:EE:FF:00:11' },
    ]}
    expect(filterLinksByMac(data, 'cc:dd:ee:ff:00:11')).toHaveLength(1)
  })

  it('returns empty when no match', () => {
    const data = { links: [{ wifi_mac: 'AA:BB', ble_mac: 'CC:DD' }] }
    expect(filterLinksByMac(data, 'XX:YY')).toHaveLength(0)
  })
})

describe('filterClustersByMac', () => {
  it('matches mac in cluster macs array', () => {
    const data = { clusters: [
      { id: 'c1', macs: ['AA:BB:CC:DD:EE:01', 'AA:BB:CC:DD:EE:02'] },
    ]}
    expect(filterClustersByMac(data, 'aa:bb:cc:dd:ee:02')).toHaveLength(1)
  })

  it('handles missing macs array', () => {
    const data = { clusters: [{ id: 'c1' }] }
    expect(filterClustersByMac(data, 'aa:bb')).toHaveLength(0)
  })
})

describe('filterRotationsByMac', () => {
  it('matches old_mac', () => {
    const data = { rotations: [
      { old_mac: 'AA:BB:CC:DD:EE:01', new_mac: '11:22:33:44:55:66' },
    ]}
    expect(filterRotationsByMac(data, 'aa:bb:cc:dd:ee:01')).toHaveLength(1)
  })

  it('matches new_mac', () => {
    const data = { rotations: [
      { old_mac: 'AA:BB', new_mac: 'CC:DD:EE:FF:00:11' },
    ]}
    expect(filterRotationsByMac(data, 'cc:dd:ee:ff:00:11')).toHaveLength(1)
  })
})

describe('filterAlertsByMac', () => {
  it('filters by bssid case-insensitively', () => {
    const alerts = [
      { bssid: 'AA:BB:CC:DD:EE:01', type: 'EVIL_TWIN' },
      { bssid: '11:22:33:44:55:66', type: 'DEAUTH' },
    ]
    expect(filterAlertsByMac(alerts, 'aa:bb:cc:dd:ee:01')).toHaveLength(1)
  })

  it('returns empty for null mac', () => {
    expect(filterAlertsByMac([{ bssid: 'aa' }], null)).toEqual([])
  })
})


// ──────────────────────────────────────────────────────────────────
//  threatConstants
// ──────────────────────────────────────────────────────────────────

describe('SEVERITY_COLORS', () => {
  it('has both lowercase and uppercase keys', () => {
    expect(SEVERITY_COLORS.critical).toBeDefined()
    expect(SEVERITY_COLORS.CRITICAL).toBeDefined()
    expect(SEVERITY_COLORS.high).toBeDefined()
    expect(SEVERITY_COLORS.HIGH).toBeDefined()
  })

  it('all colors are CSS variables', () => {
    for (const color of Object.values(SEVERITY_COLORS)) {
      expect(color).toMatch(/^var\(--/)
    }
  })
})

describe('TEMPLATE_LABELS', () => {
  it('contains key attack chain templates', () => {
    expect(TEMPLATE_LABELS.EVIL_TWIN_SETUP).toBe('Evil Twin')
    expect(TEMPLATE_LABELS.PMKID_SWEEP).toBe('PMKID Sweep')
    expect(TEMPLATE_LABELS.CRYPTO_DOWNGRADE).toBe('Crypto Downgrade')
  })
})
