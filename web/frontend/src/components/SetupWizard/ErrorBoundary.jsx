import { Component } from 'react'

/**
 * ErrorBoundary wraps each phase component to prevent a crash in one phase
 * from taking down the entire wizard.
 */
export class ErrorBoundary extends Component {
  constructor(props) {
    super(props)
    this.state = { hasError: false, error: null }
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error }
  }

  componentDidCatch(error, info) {
    if (import.meta.env.DEV) console.error('Phase error:', error, info)
  }

  render() {
    if (this.state.hasError) {
      return (
        <div style={{
          padding: '20px', textAlign: 'center', color: 'var(--aegis-danger)',
          borderRadius: 8, background: 'color-mix(in srgb, var(--aegis-danger) 10%, transparent)',
          border: '1px solid color-mix(in srgb, var(--aegis-danger) 40%, transparent)',
        }}>
          <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
            An error occurred in this phase
          </div>
          <div style={{ fontSize: 11, color: 'var(--aegis-muted)', marginBottom: 12, lineHeight: 1.4 }}>
            {this.state.error?.message || 'Unknown error'}
          </div>
          <button onClick={() => this.setState({ hasError: false, error: null })} style={{
            padding: '6px 12px', fontSize: 11, borderRadius: 6,
            background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)', border: 'none',
            cursor: 'pointer',
          }}>
            Retry
          </button>
        </div>
      )
    }

    return this.props.children
  }
}
