import { useState, useEffect, useRef } from 'react'

export function OuiPanel() {
  const [ouiStatus, setOuiStatus] = useState(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [searchResults, setSearchResults] = useState([])
  const [msg, setMsg] = useState('')
  const debounceRef = useRef(null)

  useEffect(() => {
    loadStatus()
  }, [])

  const loadStatus = async () => {
    try {
      const res = await fetch('/api/system/oui/status')
      setOuiStatus(await res.json())
    } catch (err) {
      console.warn('[OuiPanel] status load error: ' + err.message)
    }
  }

  const downloadOui = async () => {
    setMsg('Downloading...')
    try {
      const res = await fetch('/api/system/oui/download', { method: 'POST' })
      const data = await res.json()
      setMsg(data.message || 'Done')
      loadStatus()
    } catch (e) {
      setMsg('Error: ' + e.message)
    }
    setTimeout(() => setMsg(''), 5000)
  }

  const reloadOui = async () => {
    setMsg('Reloading...')
    try {
      const res = await fetch('/api/system/oui/reload', { method: 'POST' })
      const data = await res.json()
      setMsg(data.message || 'Done')
      loadStatus()
    } catch (e) {
      setMsg('Error: ' + e.message)
    }
    setTimeout(() => setMsg(''), 3000)
  }

  const handleSearch = (q) => {
    setSearchQuery(q)
    if (debounceRef.current) clearTimeout(debounceRef.current)
    debounceRef.current = setTimeout(async () => {
      if (q.trim().length < 2) { setSearchResults([]); return }
      try {
        const res = await fetch(`/api/oui/search?q=${encodeURIComponent(q)}`)
        setSearchResults(await res.json())
      } catch (err) {
        console.warn('[OuiPanel] search error: ' + err.message)
      }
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
