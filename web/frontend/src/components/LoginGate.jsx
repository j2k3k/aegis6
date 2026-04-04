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
           style={{ background: 'var(--aegis-bg, #0d0e1a)' }}>
        <div className="text-xs" style={{ color: 'var(--aegis-muted, #666)' }}>Connecting...</div>
      </div>
    )
  }

  // Authenticated — render app
  if (authState === 'ok') return children

  // Login screen
  return (
    <div className="fixed inset-0 flex items-center justify-center"
         style={{ background: 'var(--aegis-bg, #0d0e1a)' }}>
      <form onSubmit={handleSubmit} className="w-[360px] p-6 rounded-lg border"
            style={{ background: 'var(--aegis-bg2, #141527)', borderColor: 'var(--aegis-border, #2a2b3d)' }}>

        {/* Header */}
        <div className="text-center mb-6">
          <div className="text-sm font-bold tracking-wider mb-1"
               style={{ color: 'var(--aegis-accent, #60a5fa)' }}>AEGIS-6</div>
          <div className="text-[10px] uppercase tracking-widest"
               style={{ color: 'var(--aegis-muted, #666)' }}>Authentication Required</div>
        </div>

        {/* API Key input */}
        <label className="block text-[10px] font-medium mb-1.5 uppercase tracking-wider"
               style={{ color: 'var(--aegis-muted, #666)' }}>
          API Key
        </label>
        <input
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
          className="w-full px-3 py-2 rounded border text-xs outline-none mb-1"
          style={{
            background: 'var(--aegis-bg, #0d0e1a)',
            borderColor: error ? '#ef4444' : 'var(--aegis-border, #2a2b3d)',
            color: 'var(--aegis-text, #e0e0e0)',
          }}
        />

        {/* Error message */}
        {error && (
          <div className="text-[10px] mb-2" style={{ color: '#ef4444' }}>{error}</div>
        )}

        {/* Hint */}
        <div className="text-[10px] mb-4" style={{ color: 'var(--aegis-muted, #666)' }}>
          Key is in <code className="px-1 py-0.5 rounded text-[9px]"
                         style={{ background: 'var(--aegis-bg, #0d0e1a)' }}>~/.aegis6/api_key</code>
        </div>

        {/* Submit */}
        <button type="submit" disabled={submitting || !key.trim()}
                className="w-full py-2 rounded text-xs font-medium transition-opacity"
                style={{
                  background: 'var(--aegis-accent, #60a5fa)',
                  color: 'var(--aegis-on-color, #fff)',
                  opacity: submitting || !key.trim() ? 0.5 : 1,
                }}>
          {submitting ? 'Authenticating...' : 'Authenticate'}
        </button>
      </form>
    </div>
  )
}
