import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'

vi.mock('../utils/threatConstants', () => ({
  SEVERITY_COLORS: {
    CRITICAL: 'var(--aegis-danger)',
    HIGH: 'var(--aegis-warning)',
    MEDIUM: 'var(--aegis-risk-med)',
    LOW: 'var(--aegis-info)',
  },
}))

import {
  SeverityBadge,
  severityColor,
  riskColor,
} from '../components/shared/SeverityBadge'
import { ErrorBoundary } from '../components/ErrorBoundary'

describe('SeverityBadge', () => {
  it('renders null when severity is undefined', () => {
    const { container } = render(<SeverityBadge severity={undefined} />)
    expect(container.innerHTML).toBe('')
  })

  it('renders null when severity is null', () => {
    const { container } = render(<SeverityBadge severity={null} />)
    expect(container.innerHTML).toBe('')
  })

  it('renders severity label in uppercase', () => {
    const { container } = render(<SeverityBadge severity="high" />)
    expect(container.textContent).toBe('HIGH')
  })

  it('applies size="xs" classes (text-[9px])', () => {
    const { container } = render(<SeverityBadge severity="HIGH" size="xs" />)
    const span = container.querySelector('span')
    expect(span.className).toContain('text-[9px]')
    expect(span.className).toContain('px-1')
    expect(span.className).toContain('py-0')
  })

  it('applies default sm size classes (text-[10px])', () => {
    const { container } = render(<SeverityBadge severity="HIGH" />)
    const span = container.querySelector('span')
    expect(span.className).toContain('text-[10px]')
    expect(span.className).toContain('px-1.5')
    expect(span.className).toContain('py-0.5')
  })

  it('applies custom className', () => {
    const { container } = render(
      <SeverityBadge severity="HIGH" className="my-custom-class" />
    )
    const span = container.querySelector('span')
    expect(span.className).toContain('my-custom-class')
  })

  it('applies background color from SEVERITY_COLORS', () => {
    const { container } = render(<SeverityBadge severity="HIGH" />)
    const span = container.querySelector('span')
    expect(span.style.background).toBe('var(--aegis-warning)')
  })

  it('handles lowercase severity', () => {
    const { container } = render(<SeverityBadge severity="critical" />)
    expect(container.textContent).toBe('CRITICAL')
    const span = container.querySelector('span')
    expect(span.style.background).toBe('var(--aegis-danger)')
  })
})

describe('severityColor', () => {
  it('returns matching color for known severity', () => {
    expect(severityColor('CRITICAL')).toBe('var(--aegis-danger)')
    expect(severityColor('HIGH')).toBe('var(--aegis-warning)')
    expect(severityColor('MEDIUM')).toBe('var(--aegis-risk-med)')
    expect(severityColor('LOW')).toBe('var(--aegis-info)')
  })

  it('returns color for lowercase severity', () => {
    expect(severityColor('critical')).toBe('var(--aegis-danger)')
    expect(severityColor('high')).toBe('var(--aegis-warning)')
  })

  it('returns muted for unknown severity', () => {
    expect(severityColor('UNKNOWN')).toBe('var(--aegis-muted)')
  })

  it('handles null/undefined gracefully', () => {
    expect(severityColor(null)).toBe('var(--aegis-muted)')
    expect(severityColor(undefined)).toBe('var(--aegis-muted)')
  })
})

describe('riskColor', () => {
  it('returns critical color for score >= 90', () => {
    expect(riskColor(90)).toBe('var(--aegis-risk-critical)')
    expect(riskColor(95)).toBe('var(--aegis-risk-critical)')
    expect(riskColor(100)).toBe('var(--aegis-risk-critical)')
  })

  it('returns high color for score >= 70 and < 90', () => {
    expect(riskColor(70)).toBe('var(--aegis-risk-high)')
    expect(riskColor(89)).toBe('var(--aegis-risk-high)')
  })

  it('returns med-high color for score >= 50 and < 70', () => {
    expect(riskColor(50)).toBe('var(--aegis-risk-med-high)')
    expect(riskColor(69)).toBe('var(--aegis-risk-med-high)')
  })

  it('returns med color for score >= 30 and < 50', () => {
    expect(riskColor(30)).toBe('var(--aegis-risk-med)')
    expect(riskColor(49)).toBe('var(--aegis-risk-med)')
  })

  it('returns med-low color for score >= 15 and < 30', () => {
    expect(riskColor(15)).toBe('var(--aegis-risk-med-low)')
    expect(riskColor(29)).toBe('var(--aegis-risk-med-low)')
  })

  it('returns low color for score < 15', () => {
    expect(riskColor(0)).toBe('var(--aegis-risk-low)')
    expect(riskColor(14)).toBe('var(--aegis-risk-low)')
  })
})

describe('ErrorBoundary', () => {
  it('renders children when no error', () => {
    const { container } = render(
      <ErrorBoundary>
        <div>Test content</div>
      </ErrorBoundary>
    )
    expect(container.textContent).toContain('Test content')
  })

  it('renders crash message when child throws', () => {
    function Bomb() {
      throw new Error('boom')
    }

    vi.spyOn(console, 'error').mockImplementation(() => {})

    const { container } = render(
      <ErrorBoundary name="TestComponent">
        <Bomb />
      </ErrorBoundary>
    )

    expect(container.textContent).toContain('TestComponent crashed')
    expect(container.textContent).toContain('boom')

    vi.restoreAllMocks()
  })

  it('retry button resets the error state', () => {
    let shouldThrow = true

    function ConditionalBomb() {
      if (shouldThrow) {
        throw new Error('boom')
      }
      return <div>Recovered</div>
    }

    vi.spyOn(console, 'error').mockImplementation(() => {})

    const { container, rerender } = render(
      <ErrorBoundary name="TestComponent">
        <ConditionalBomb />
      </ErrorBoundary>
    )

    expect(container.textContent).toContain('TestComponent crashed')

    shouldThrow = false

    const retryButton = container.querySelector('button')
    fireEvent.click(retryButton)

    rerender(
      <ErrorBoundary name="TestComponent">
        <ConditionalBomb />
      </ErrorBoundary>
    )

    expect(container.textContent).toContain('Recovered')

    vi.restoreAllMocks()
  })

  it('displays component name in crash message', () => {
    function Bomb() {
      throw new Error('test error')
    }

    vi.spyOn(console, 'error').mockImplementation(() => {})

    const { container } = render(
      <ErrorBoundary name="MyCustomComponent">
        <Bomb />
      </ErrorBoundary>
    )

    expect(container.textContent).toContain('MyCustomComponent crashed')

    vi.restoreAllMocks()
  })

  it('uses "Component" as default name when not provided', () => {
    function Bomb() {
      throw new Error('test error')
    }

    vi.spyOn(console, 'error').mockImplementation(() => {})

    const { container } = render(
      <ErrorBoundary>
        <Bomb />
      </ErrorBoundary>
    )

    expect(container.textContent).toContain('Component crashed')

    vi.restoreAllMocks()
  })
})
