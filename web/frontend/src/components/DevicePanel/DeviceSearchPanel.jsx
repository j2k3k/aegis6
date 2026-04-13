import { useState, useCallback, useRef } from 'react'
import { apiFetch } from '../../hooks/useApi'
import { useDeviceStore } from '../../stores/deviceStore'
import { IconX } from '../Icons'

/**
 * DeviceSearchPanel — MAC/OUI/vendor/SSID search with association reveal.
 * Overrides visibility filters for matching devices.
 *
 * Search modes:
 *   mac:AA:BB:CC:DD:EE:FF — exact MAC
 *   oui:18:FE:34          — OUI prefix
 *   vendor:espressif       — vendor substring
 *   ssid:MeshNetwork       — SSID match
 *   (no prefix)            — fuzzy match
 */
export function DeviceSearchPanel({ onClose }) {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState(null)
  const [loading, setLoading] = useState(false)
  const [revealAssociations, setRevealAssociations] = useState(true)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const debounceRef = useRef(null)

  const doSearch = useCallback(async (q) => {
    if (!q || q.length < 2) {
      setResults(null)
      return
    }
    setLoading(true)
    const params = new URLSearchParams({
      q,
      reveal_associations: revealAssociations ? 'true' : 'false',
      limit: '50',
    })
    const data = await apiFetch(`/api/devices/search?${params}`, {}, { silent: true })
    setLoading(false)
    if (data) setResults(data)
  }, [revealAssociations])

  const handleInput = (val) => {
    setQuery(val)
    if (debounceRef.current) clearTimeout(debounceRef.current)
    debounceRef.current = setTimeout(() => doSearch(val), 300)
  }

  const matched = results?.devices?.filter(d => d._search_match) || []
  const associated = results?.devices?.filter(d => d._association_reveal) || []
  const associations = results?.associations || []

  return (
    <div className="flex flex-col h-full" style={{ background: 'var(--aegis-bg2)' }}>
      {/* Header */}
      <div className="flex items-center justify-between px-3 py-2 border-b shrink-0"
           style={{ borderColor: 'var(--aegis-border)' }}>
        <span className="text-xs font-bold" style={{ color: 'var(--aegis-text)' }}>
          Device Search
        </span>
        <button onClick={onClose} className="flex items-center px-1"
                style={{ color: 'var(--aegis-muted)' }} aria-label="Close search">
          <IconX size={14} />
        </button>
      </div>

      {/* Search input */}
      <div className="px-3 py-2 border-b shrink-0" style={{ borderColor: 'var(--aegis-border)' }}>
        <input
          type="text"
          value={query}
          onChange={e => handleInput(e.target.value)}
          placeholder="mac:AA:BB:CC  oui:18:FE:34  vendor:espressif  ssid:Mesh"
          className="w-full px-2.5 py-1.5 rounded border text-[11px] outline-none font-mono"
          style={{
            background: 'var(--aegis-bg)',
            borderColor: 'var(--aegis-accent)',
            color: 'var(--aegis-text)',
          }}
          autoFocus
        />
        <div className="flex items-center gap-3 mt-1.5">
          <label className="flex items-center gap-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={revealAssociations}
              onChange={() => {
                setRevealAssociations(v => !v)
                if (query.length >= 2) setTimeout(() => doSearch(query), 50)
              }}
              style={{ accentColor: 'var(--aegis-accent)' }}
            />
            <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
              Show associations
            </span>
          </label>
          {loading && (
            <span className="text-[10px]" style={{ color: 'var(--aegis-accent)' }}>
              Searching...
            </span>
          )}
        </div>
      </div>

      {/* Results */}
      <div className="flex-1 overflow-auto px-3 py-2">
        {!results && !loading && (
          <div className="text-[11px] py-8 text-center" style={{ color: 'var(--aegis-muted)', lineHeight: 1.8 }}>
            Search by MAC address, OUI prefix, vendor name, or SSID.
            <br />
            Prefix with <code style={{ color: 'var(--aegis-accent)' }}>mac:</code>{' '}
            <code style={{ color: 'var(--aegis-accent)' }}>oui:</code>{' '}
            <code style={{ color: 'var(--aegis-accent)' }}>vendor:</code>{' '}
            <code style={{ color: 'var(--aegis-accent)' }}>ssid:</code> for targeted search.
          </div>
        )}

        {results && matched.length === 0 && associated.length === 0 && (
          <div className="text-[11px] py-8 text-center" style={{ color: 'var(--aegis-muted)' }}>
            No devices found for "{query}"
          </div>
        )}

        {/* Filtered note */}
        {results?.filtered_note && (
          <div className="text-[10px] px-2.5 py-1.5 rounded mb-2"
               style={{
                 background: 'color-mix(in srgb, var(--aegis-warning) 10%, var(--aegis-bg))',
                 border: '1px solid color-mix(in srgb, var(--aegis-warning) 30%, var(--aegis-border))',
                 color: 'var(--aegis-warning)',
               }}>
            {results.filtered_note}
          </div>
        )}

        {/* Direct matches */}
        {matched.length > 0 && (
          <div className="mb-3">
            <div className="text-[10px] font-semibold mb-1.5" style={{ color: 'var(--aegis-text)' }}>
              Matches ({matched.length})
            </div>
            {matched.map(d => (
              <DeviceSearchRow key={d.bssid} device={d} onClick={() => selectDevice(d.bssid)} isMatch />
            ))}
          </div>
        )}

        {/* Associated devices */}
        {associated.length > 0 && (
          <div className="mb-3">
            <div className="text-[10px] font-semibold mb-1.5" style={{ color: 'var(--aegis-muted)' }}>
              Associated Devices ({associated.length})
            </div>
            {associated.map(d => (
              <DeviceSearchRow key={d.bssid} device={d} onClick={() => selectDevice(d.bssid)} />
            ))}
          </div>
        )}

        {/* Associations list */}
        {associations.length > 0 && (
          <div>
            <div className="text-[10px] font-semibold mb-1.5" style={{ color: 'var(--aegis-muted)' }}>
              Communication Links ({associations.length})
            </div>
            {associations.slice(0, 20).map((a, i) => (
              <div key={i} className="flex items-center gap-1.5 py-0.5 text-[10px] font-mono"
                   style={{ color: 'var(--aegis-muted)' }}>
                <span style={{ color: 'var(--aegis-text)' }}>{a.device_a?.substring(0, 17)}</span>
                <span style={{ color: 'var(--aegis-accent)' }}>{a.action_type || 'link'}</span>
                <span style={{ color: 'var(--aegis-text)' }}>{a.device_b?.substring(0, 17)}</span>
              </div>
            ))}
            {associations.length > 20 && (
              <div className="text-[10px] py-1" style={{ color: 'var(--aegis-muted)' }}>
                ... and {associations.length - 20} more
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}


function DeviceSearchRow({ device, onClick, isMatch = false }) {
  const d = device
  return (
    <div
      onClick={onClick}
      className="flex items-center gap-2 px-2.5 py-1.5 rounded cursor-pointer mb-0.5"
      style={{
        background: 'var(--aegis-bg)',
        border: `1px solid ${isMatch ? 'var(--aegis-accent)' : 'var(--aegis-border)'}`,
        borderLeft: isMatch ? '3px solid var(--aegis-accent)' : '3px solid var(--aegis-border)',
        opacity: d._ingestion_filtered ? 0.5 : 1,
      }}
    >
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <span className="text-[11px] font-mono font-medium truncate"
                style={{ color: 'var(--aegis-text)' }}>
            {d.ssid || d.bssid}
          </span>
          <span className="text-[9px] px-1 py-0.5 rounded shrink-0"
                style={{
                  background: 'var(--aegis-bg2)',
                  color: 'var(--aegis-muted)',
                  border: '1px solid var(--aegis-border)',
                }}>
            {d.device_class || 'unknown'}
          </span>
          {d._ingestion_filtered && (
            <span className="text-[8px] px-1 py-0.5 rounded shrink-0"
                  style={{ background: 'color-mix(in srgb, var(--aegis-warning) 15%, transparent)', color: 'var(--aegis-warning)' }}>
              filtered
            </span>
          )}
          {d._association_reveal && (
            <span className="text-[8px] px-1 py-0.5 rounded shrink-0"
                  style={{ background: 'color-mix(in srgb, var(--aegis-cyan, var(--aegis-accent)) 15%, transparent)', color: 'var(--aegis-accent)' }}>
              assoc
            </span>
          )}
        </div>
        <div className="text-[9px] font-mono truncate" style={{ color: 'var(--aegis-muted)' }}>
          {d.bssid}{d.vendor ? ` · ${d.vendor}` : ''}{d.signal_dbm ? ` · ${d.signal_dbm} dBm` : ''}
        </div>
      </div>
    </div>
  )
}
