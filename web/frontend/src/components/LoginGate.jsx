import { useState, useEffect, useRef } from 'react'
import { checkAuth, login } from '../lib/apiAuth'

/**
 * LoginGate — wraps the app and shows a login screen when auth is required
 * but the session is not authenticated. Once authenticated, renders children.
 */
export function LoginGate({ children }) {
  const [authState, setAuthState] = useState(null) // null = loading, 'ok' = authed, 'login' = need login
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [key, setKey] = useState('')
  const inputRef = useRef(null)

  useEffect(() => {
    checkAuth().then(result => {
      if (!result.auth_required || result.authenticated) {
        setAuthState('ok')
      } else {
        setAuthState('login')
      }
    }).catch(() => {
      // Can't reach server — show app anyway, it'll show disconnected state
      setAuthState('ok')
    })
  }, [])

  const handleSubmit = async (e) => {
    e.preventDefault()
    if (!key.trim()) return
    setError('')
    setSubmitting(true)
    try {
      await login(key.trim())
      setAuthState('ok')
    } catch (err) {
      setError(err.message || 'Authentication failed')
      inputRef.current?.select()
    } finally {
      setSubmitting(false)
    }
  }

  // Loading state
  if (authState === null) {
    return (
      <div className="fixed inset-0 flex items-center justify-center"
           style={{ background: 'var(--aegis-bg)' }}>
        <div className="text-xs" style={{ color: 'var(--aegis-muted)' }}>Connecting...</div>
      </div>
    )
  }

  // Authenticated — render app
  if (authState === 'ok') return children

  // Login screen
  return (
    <div className="fixed inset-0 flex items-center justify-center"
         style={{ background: 'var(--aegis-bg)' }}>
      <form onSubmit={handleSubmit} className="w-[360px] p-6 border"
            style={{ background: 'var(--aegis-bg2)', borderColor: 'var(--aegis-border-solid)', borderRadius: 8 }}>

        {/* Header */}
        <div className="text-center mb-6">
          <div className="text-sm font-bold tracking-wider mb-1"
               style={{ color: 'var(--aegis-accent)' }}>AEGIS-6</div>
          <div className="text-[10px] uppercase tracking-widest"
               style={{ color: 'var(--aegis-muted)' }}>Authentication Required</div>
        </div>

        {/* API Key input */}
        <label htmlFor="api-key-input"
               className="block text-[10px] font-medium mb-1.5 uppercase tracking-wider"
               style={{ color: 'var(--aegis-muted)' }}>
          API Key
        </label>
        <input
          id="api-key-input"
          ref={inputRef}
          type="password"
          value={key}
          onChange={e => setKey(e.target.value)}
          placeholder="Enter API key..."
          autoFocus
          autoComplete="off"
          data-1p-ignore="true"
          data-lpignore="true"
          data-form-type="other"
          spellCheck={false}
          className="w-full px-3 py-2 border text-xs outline-none mb-1"
          style={{
            background: 'var(--aegis-bg)',
            borderColor: error ? 'var(--aegis-danger)' : 'var(--aegis-border-solid)',
            color: 'var(--aegis-text)',
            borderRadius: 4,
          }}
        />

        {/* Error message */}
        {error && (
          <div className="text-[10px] mb-2" style={{ color: 'var(--aegis-danger)' }}>{error}</div>
        )}

        {/* Hint */}
        <div className="text-[10px] mb-4" style={{ color: 'var(--aegis-muted)' }}>
          Key is in <code className="px-1 py-0.5 text-[9px]"
                         style={{ background: 'var(--aegis-bg)', borderRadius: 4 }}>~/.aegis6/api_key</code>
        </div>

        {/* Submit */}
        <button type="submit" disabled={submitting || !key.trim()}
                className="w-full py-2 text-xs font-medium transition-opacity"
                style={{
                  background: 'var(--aegis-btn-primary-bg)',
                  color: 'var(--aegis-btn-primary-text)',
                  borderRadius: 4,
                  border: 'none',
                  opacity: submitting || !key.trim() ? 0.5 : 1,
                }}>
          {submitting ? 'Authenticating...' : 'Authenticate'}
        </button>
      </form>
    </div>
  )
}
