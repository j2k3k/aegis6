import { useState, useEffect, useRef } from 'react'
import { apiFetch } from '../../hooks/useApi'

export function OuiPanel() {
  const [ouiStatus, setOuiStatus] = useState(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [searchResults, setSearchResults] = useState([])
  const [msg, setMsg] = useState('')
  const debounceRef = useRef(null)
  const msgTimerRef = useRef(null)
  const searchRequestRef = useRef(0)

  const showMessage = (text, duration = 3000) => {
    if (msgTimerRef.current) clearTimeout(msgTimerRef.current)
    setMsg(text)
    msgTimerRef.current = setTimeout(() => setMsg(''), duration)
  }

  useEffect(() => {
    loadStatus()
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current)
      if (msgTimerRef.current) clearTimeout(msgTimerRef.current)
    }
  }, [])

  const loadStatus = async () => {
    const data = await apiFetch('/api/system/oui/status', {}, { allowHttpError: true })
    if (data?.error) {
      showMessage(`Error: ${data.error}`)
      return
    }
    if (data) setOuiStatus(data)
  }

  const downloadOui = async () => {
    showMessage('Downloading...', 10000)
    const data = await apiFetch('/api/system/oui/download', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      showMessage(`Error: ${data.error}`, 5000)
    } else if (data) {
      showMessage(data.message || 'Done', 5000)
      loadStatus()
    } else {
      showMessage('Error: Failed to download', 5000)
    }
  }

  const reloadOui = async () => {
    showMessage('Reloading...', 10000)
    const data = await apiFetch('/api/system/oui/reload', { method: 'POST' }, { retries: 1, confirm: true, allowHttpError: true })
    if (data?.error) {
      showMessage(`Error: ${data.error}`)
    } else if (data) {
      showMessage(data.message || 'Done')
      loadStatus()
    } else {
      showMessage('Error: Failed to reload')
    }
  }

  const handleSearch = (q) => {
    setSearchQuery(q)
    if (debounceRef.current) clearTimeout(debounceRef.current)
    debounceRef.current = setTimeout(async () => {
      const query = q.trim()
      if (query.length < 2) {
        setSearchResults([])
        return
      }
      const requestId = searchRequestRef.current + 1
      searchRequestRef.current = requestId
      const data = await apiFetch(`/api/oui/search?q=${encodeURIComponent(query)}`, {}, { allowHttpError: true })
      if (requestId !== searchRequestRef.current) return
      if (data?.error) {
        setSearchResults([])
        return
      }
      setSearchResults(Array.isArray(data) ? data : [])
    }, 300)
  }

  return (
    <div className="p-3 text-xs space-y-3">
      {msg && <div className="px-2 py-1 rounded text-[10px]" style={{ background: 'var(--aegis-accent)', color: '#fff' }}>{msg}</div>}

      {/* Status */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>OUI Database</div>
        {ouiStatus ? (
          <div className="space-y-0.5">
            <div>Found: <span className="font-medium">{ouiStatus.found ? 'Yes' : 'No'}</span></div>
            {ouiStatus.found && (
              <>
                <div>Size: {ouiStatus.size_kb} KB</div>
                <div>Modified: {ouiStatus.modified}</div>
              </>
            )}
            <div>Loaded vendors: <span className="font-medium">{ouiStatus.loaded}</span></div>
          </div>
        ) : <span style={{ color: 'var(--aegis-muted)' }}>Loading...</span>}
      </div>

      {/* Actions */}
      <div className="flex gap-2">
        <button onClick={downloadOui} className="px-2 py-0.5 rounded border text-[10px] font-medium"
                style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}>
          Download OUI
        </button>
        <button onClick={reloadOui} className="px-2 py-0.5 rounded border text-[10px] font-medium"
                style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}>
          Reload
        </button>
      </div>

      {/* Search */}
      <div>
        <div className="text-[10px] font-bold uppercase mb-1" style={{ color: 'var(--aegis-muted)' }}>Search</div>
        <input value={searchQuery} onChange={e => handleSearch(e.target.value)}
               placeholder="MAC prefix or vendor name..."
               className="w-full px-2 py-1 rounded border outline-none"
               style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
        {searchResults.length > 0 && (
          <div className="mt-1 max-h-32 overflow-auto rounded border" style={{ borderColor: 'var(--aegis-border)' }}>
            {searchResults.map((r, i) => (
              <div key={i} className="flex items-center justify-between px-2 py-1"
                   style={{ borderBottom: '1px solid var(--aegis-border)' }}>
                <span className="font-mono">{r.prefix}</span>
                <span style={{ color: 'var(--aegis-muted)' }}>{r.vendor}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
