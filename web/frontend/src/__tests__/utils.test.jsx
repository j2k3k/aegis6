import { describe, it, expect, vi } from 'vitest'
import { render } from '@testing-library/react'

// DeviceTable utilities
import { ROW_HEIGHT, formatAge, riskColor, SignalBars } from '../components/DevicePanel/DeviceTableUtils'

// EventCard utilities
import { TYPE_STYLES, formatTime, formatRelativeTime, MacLabel } from '../components/Timeline/EventCardUtils'

describe('DeviceTableUtils', () => {
  describe('ROW_HEIGHT', () => {
    it('is 36px', () => {
      expect(ROW_HEIGHT).toBe(36)
    })
  })

  describe('formatAge', () => {
    it('returns dash for null', () => {
      expect(formatAge(null)).toBe('-')
      expect(formatAge(undefined)).toBe('-')
    })

    it('formats seconds', () => {
      expect(formatAge(30)).toBe('30s')
      expect(formatAge(0)).toBe('0s')
    })

    it('formats minutes', () => {
      expect(formatAge(120)).toBe('2m')
      expect(formatAge(3599)).toBe('60m')
    })

    it('formats hours', () => {
      expect(formatAge(3600)).toBe('1h')
      expect(formatAge(7200)).toBe('2h')
    })

    it('formats days', () => {
      expect(formatAge(86400)).toBe('1d')
      expect(formatAge(172800)).toBe('2d')
    })
  })

  describe('riskColor', () => {
    it('returns critical for 90+', () => {
      expect(riskColor(90)).toBe('var(--aegis-risk-critical)')
      expect(riskColor(100)).toBe('var(--aegis-risk-critical)')
    })

    it('returns high for 70-89', () => {
      expect(riskColor(70)).toBe('var(--aegis-risk-high)')
      expect(riskColor(89)).toBe('var(--aegis-risk-high)')
    })

    it('returns med-high for 50-69', () => {
      expect(riskColor(50)).toBe('var(--aegis-risk-med-high)')
    })

    it('returns med for 30-49', () => {
      expect(riskColor(30)).toBe('var(--aegis-risk-med)')
    })

    it('returns med-low for 15-29', () => {
      expect(riskColor(15)).toBe('var(--aegis-risk-med-low)')
    })

    it('returns low for under 15', () => {
      expect(riskColor(0)).toBe('var(--aegis-risk-low)')
      expect(riskColor(14)).toBe('var(--aegis-risk-low)')
    })
  })

  describe('SignalBars', () => {
    it('renders 4 bars', () => {
      const { container } = render(<SignalBars dbm={-55} />)
      const bars = container.querySelectorAll('span > span')
      expect(bars.length).toBe(4)
    })

    it('shows title with dBm value', () => {
      const { container } = render(<SignalBars dbm={-65} />)
      expect(container.firstChild.title).toBe('-65 dBm')
    })
  })
})

describe('EventCardUtils', () => {
  describe('TYPE_STYLES', () => {
    it('has all 6 event types', () => {
      expect(Object.keys(TYPE_STYLES)).toEqual(['alert', 'rule', 'ai', 'note', 'p2p', 'whitelist_prompt'])
    })

    it('each style has border, icon, badge', () => {
      Object.values(TYPE_STYLES).forEach(style => {
        expect(style.border).toBeDefined()
        expect(style.icon).toBeDefined()
        expect(style.badge).toBeDefined()
      })
    })
  })

  describe('formatTime', () => {
    it('returns empty for falsy input', () => {
      expect(formatTime(null)).toBe('')
      expect(formatTime('')).toBe('')
      expect(formatTime(0)).toBe('')
    })

    it('formats a valid timestamp', () => {
      const result = formatTime('2025-01-15T14:30:00')
      expect(result).toMatch(/\d{1,2}:\d{2}:\d{2}/)
    })
  })

  describe('formatRelativeTime', () => {
    it('returns empty for falsy input', () => {
      expect(formatRelativeTime(null)).toBe('')
      expect(formatRelativeTime('')).toBe('')
    })

    it('returns "just now" for recent timestamps', () => {
      const now = new Date().toISOString()
      expect(formatRelativeTime(now)).toBe('just now')
    })

    it('returns seconds ago', () => {
      const ts = new Date(Date.now() - 30000).toISOString()
      expect(formatRelativeTime(ts)).toMatch(/\d+s ago/)
    })

    it('returns minutes ago', () => {
      const ts = new Date(Date.now() - 180000).toISOString()
      expect(formatRelativeTime(ts)).toMatch(/\d+m ago/)
    })

    it('returns hours ago', () => {
      const ts = new Date(Date.now() - 7200000).toISOString()
      expect(formatRelativeTime(ts)).toMatch(/\d+h ago/)
    })

    it('returns days ago', () => {
      const ts = new Date(Date.now() - 172800000).toISOString()
      expect(formatRelativeTime(ts)).toMatch(/\d+d ago/)
    })
  })

  describe('MacLabel', () => {
    it('returns null for no mac', () => {
      const { container } = render(<MacLabel mac="" onClick={() => {}} />)
      expect(container.innerHTML).toBe('')
    })

    it('renders mac address', () => {
      const { container } = render(<MacLabel mac="AA:BB:CC:DD:EE:FF" onClick={() => {}} />)
      expect(container.textContent).toContain('AA:BB:CC:DD:EE:FF')
    })

    it('shows vendor when not Unknown', () => {
      const { container } = render(<MacLabel mac="AA:BB:CC:DD:EE:FF" vendor="Apple" onClick={() => {}} />)
      expect(container.textContent).toContain('(Apple)')
    })

    it('hides vendor when Unknown', () => {
      const { container } = render(<MacLabel mac="AA:BB:CC:DD:EE:FF" vendor="Unknown" onClick={() => {}} />)
      expect(container.textContent).not.toContain('Unknown')
    })

    it('calls onClick with mac', () => {
      const onClick = vi.fn()
      const { container } = render(<MacLabel mac="AA:BB:CC:DD:EE:FF" onClick={onClick} />)
      container.firstChild.click()
      expect(onClick).toHaveBeenCalledWith('AA:BB:CC:DD:EE:FF')
    })
  })
})
