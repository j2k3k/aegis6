import { useState, useCallback } from 'react'
import { getCurrentKey, rotateKey, logout } from '../../lib/apiAuth'

export function SecurityPanel() {
  const [currentKey, setCurrentKey] = useState(null)
  const [showKey, setShowKey] = useState(false)
  const [rotating, setRotating] = useState(false)
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')
  const [confirmRotate, setConfirmRotate] = useState(false)

  const handleRevealKey = useCallback(async () => {
    if (showKey) {
      setShowKey(false)
      setCurrentKey(null)
      return
    }
    try {
      const key = await getCurrentKey()
      setCurrentKey(key)
      setShowKey(true)
      setError('')
    } catch {
      setError('Failed to retrieve key')
    }
  }, [showKey])

  const handleCopy = useCallback(async () => {
    if (!currentKey) return
    try {
      await navigator.clipboard.writeText(currentKey)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      setError('Copy failed — check clipboard permissions')
    }
  }, [currentKey])

  const handleRotate = useCallback(async () => {
    if (!confirmRotate) {
      setConfirmRotate(true)
      return
    }
    setRotating(true)
    setError('')
    try {
      const keyFile = await rotateKey()
      setCurrentKey(`Key rotated. Retrieve from: ${keyFile}`)
      setShowKey(true)
      setCopied(false)
      setConfirmRotate(false)
    } catch {
      setError('Key rotation failed')
    } finally {
      setRotating(false)
    }
  }, [confirmRotate])

  const handleLogout = useCallback(async () => {
    await logout()
    window.location.reload()
  }, [])

  const sectionStyle = {
    background: 'var(--aegis-bg2)',
    border: '1px solid var(--aegis-border)',
    borderRadius: 8,
    padding: 16,
    marginBottom: 12,
  }

  const labelStyle = {
    color: 'var(--aegis-muted)',
    fontSize: 10,
    textTransform: 'uppercase',
    letterSpacing: '0.05em',
    fontWeight: 600,
    marginBottom: 8,
  }

  const btnBase = {
    padding: '6px 12px',
    borderRadius: 8,
    fontSize: 11,
    fontWeight: 500,
    border: '1px solid var(--aegis-border)',
    cursor: 'pointer',
  }

  return (
    <div className="max-w-xl space-y-3">
      {/* API Key Section */}
      <div style={sectionStyle}>
        <div style={labelStyle}>API Key</div>
        <div className="flex items-center gap-2 mb-3">
          <div className="flex-1 px-3 py-1.5 rounded border text-xs font-mono"
               style={{
                 background: 'var(--aegis-bg)',
                 borderColor: 'var(--aegis-border)',
                 color: 'var(--aegis-text)',
                 overflow: 'hidden',
                 textOverflow: 'ellipsis',
                 whiteSpace: 'nowrap',
               }}>
            {showKey && currentKey ? currentKey : '••••••••••••••••••••••••••••••••'}
          </div>
          <button onClick={handleRevealKey}
                  style={{ ...btnBase, background: 'var(--aegis-bg3)', color: 'var(--aegis-text)' }}>
            {showKey ? 'Hide' : 'Reveal'}
          </button>
          {showKey && currentKey && (
            <button onClick={handleCopy}
                    style={{ ...btnBase, background: 'var(--aegis-bg3)', color: copied ? 'var(--aegis-success)' : 'var(--aegis-text)' }}>
              {copied ? 'Copied' : 'Copy'}
            </button>
          )}
        </div>
        <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
          Stored in <code className="px-1 py-0.5 rounded" style={{ background: 'var(--aegis-bg)' }}>~/.aegis6/api_key</code>.
          Override with <code className="px-1 py-0.5 rounded" style={{ background: 'var(--aegis-bg)' }}>AEGIS6_API_KEY</code> env var.
        </div>
      </div>

      {/* Rotate Key Section */}
      <div style={sectionStyle}>
        <div style={labelStyle}>Key Rotation</div>
        <div className="flex items-center gap-2">
          {!confirmRotate ? (
            <button onClick={handleRotate}
                    style={{ ...btnBase, background: 'var(--aegis-bg3)', color: 'var(--aegis-warning)' }}>
              Rotate Key
            </button>
          ) : (
            <>
              <span className="text-[10px]" style={{ color: 'var(--aegis-danger)' }}>
                This will invalidate all existing sessions. Continue?
              </span>
              <button onClick={handleRotate} disabled={rotating}
                      style={{ ...btnBase, background: 'var(--aegis-danger)', color: 'var(--aegis-on-color)', borderColor: 'transparent' }}>
                {rotating ? 'Rotating...' : 'Confirm Rotate'}
              </button>
              <button onClick={() => setConfirmRotate(false)}
                      style={{ ...btnBase, background: 'var(--aegis-bg3)', color: 'var(--aegis-muted)' }}>
                Cancel
              </button>
            </>
          )}
        </div>
        <div className="text-[10px] mt-2" style={{ color: 'var(--aegis-muted)' }}>
          Generates a new key and invalidates all browser sessions. You will need to re-authenticate
          with the new key. Any external API clients will also need the new key.
        </div>
      </div>

      {/* Session Section */}
      <div style={sectionStyle}>
        <div style={labelStyle}>Session</div>
        <button onClick={handleLogout}
                style={{ ...btnBase, background: 'var(--aegis-bg3)', color: 'var(--aegis-text)' }}>
          Logout
        </button>
        <div className="text-[10px] mt-2" style={{ color: 'var(--aegis-muted)' }}>
          Ends your current browser session. You will need to re-enter the API key.
        </div>
      </div>

      {/* Error display */}
      {error && (
        <div className="text-[10px] px-3 py-2 rounded" style={{ background: 'color-mix(in srgb, var(--aegis-danger) 10%, transparent)', color: 'var(--aegis-danger)' }}>
          {error}
        </div>
      )}
    </div>
  )
}
