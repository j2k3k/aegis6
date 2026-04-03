import { Component } from 'react'

export class ErrorBoundary extends Component {
  constructor(props) {
    super(props)
    this.state = { hasError: false, error: null }
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error }
  }

  componentDidCatch(error, errorInfo) {
    if (import.meta.env.DEV) console.error(`[ErrorBoundary:${this.props.name || 'unknown'}]`, error, errorInfo)
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex items-center justify-center p-4 m-2 rounded bg-red-900/30 border border-red-700/50" role="alert">
          <div className="text-center">
            <p className="text-red-400 font-medium text-sm">
              {this.props.name || 'Component'} crashed
            </p>
            <p className="text-red-500/70 text-xs mt-1 max-w-xs truncate">
              {this.state.error?.message}
            </p>
            <button
              onClick={() => this.setState({ hasError: false, error: null })}
              className="mt-2 px-3 py-1 text-xs rounded bg-red-800/50 hover:bg-red-700/50 text-red-300 transition-colors"
            >
              Retry
            </button>
          </div>
        </div>
      )
    }
    return this.props.children
  }
}
