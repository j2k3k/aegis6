import { useUIStore } from '../../stores/uiStore'
import { useSystemStore } from '../../stores/systemStore'
import { TIMEZONE_OPTIONS, formatClock } from '../../utils/formatTime'

/**
 * Display settings: theme, timezone, 12/24hr, show UTC.
 */
export function TimeSettings() {
  const prefs = useUIStore(s => s.timePrefs)
  const setPrefs = useUIStore(s => s.setTimePrefs)
  const theme = useSystemStore(s => s.theme)
  const setTheme = useSystemStore(s => s.setTheme)
  const showCountry = useSystemStore(s => s.showCountryColumn)
  const toggleCountry = useSystemStore(s => s.toggleCountryColumn)

  return (
    <>
      {/* Theme */}
      <div className="card mb-4">
        <h3 className="card-title">Theme</h3>
        <div className="flex items-center justify-between mt-3">
          <label className="text-xs" style={{ color: 'var(--aegis-muted)' }}>Appearance</label>
          <div className="flex gap-1">
            <button
              className="px-2 py-1 rounded text-xs"
              style={{
                background: theme === 'dark' ? 'var(--aegis-accent)20' : 'transparent',
                border: '1px solid var(--aegis-border)',
                color: theme === 'dark' ? 'var(--aegis-accent-text)' : 'var(--aegis-muted)',
              }}
              onClick={() => setTheme('dark')}
            >Dark</button>
            <button
              className="px-2 py-1 rounded text-xs"
              style={{
                background: theme === 'light' ? 'var(--aegis-accent)20' : 'transparent',
                border: '1px solid var(--aegis-border)',
                color: theme === 'light' ? 'var(--aegis-accent-text)' : 'var(--aegis-muted)',
              }}
              onClick={() => setTheme('light')}
            >Light</button>
          </div>
        </div>
      </div>

      {/* Time Display */}
      <div className="card">
        <h3 className="card-title">Time Display</h3>
        <div className="grid grid-cols-1 gap-4 mt-3">
          {/* Timezone */}
          <div className="flex items-center justify-between">
            <label htmlFor="timezone-select" className="text-xs" style={{ color: 'var(--aegis-muted)' }}>Timezone</label>
            <select
              id="timezone-select"
              className="px-2 py-1 rounded text-xs"
              style={{
                background: 'var(--aegis-bg)',
                border: '1px solid var(--aegis-border)',
                color: 'var(--aegis-text)',
                maxWidth: 220,
              }}
              value={prefs.timezone}
              onChange={e => setPrefs({ timezone: e.target.value })}
            >
              {TIMEZONE_OPTIONS.map(tz => (
                <option key={tz.value} value={tz.value}>{tz.label}</option>
              ))}
            </select>
          </div>

          {/* 12/24 hour */}
          <div className="flex items-center justify-between">
            <label className="text-xs" style={{ color: 'var(--aegis-muted)' }}>Clock format</label>
            <div className="flex gap-1">
              <button
                className="px-2 py-1 rounded text-xs"
                style={{
                  background: !prefs.hour12 ? 'var(--aegis-accent)20' : 'transparent',
                  border: '1px solid var(--aegis-border)',
                  color: !prefs.hour12 ? 'var(--aegis-accent-text)' : 'var(--aegis-muted)',
                }}
                onClick={() => setPrefs({ hour12: false })}
              >24h</button>
              <button
                className="px-2 py-1 rounded text-xs"
                style={{
                  background: prefs.hour12 ? 'var(--aegis-accent)20' : 'transparent',
                  border: '1px solid var(--aegis-border)',
                  color: prefs.hour12 ? 'var(--aegis-accent-text)' : 'var(--aegis-muted)',
                }}
                onClick={() => setPrefs({ hour12: true })}
              >12h</button>
            </div>
          </div>

          {/* Show UTC */}
          <div className="flex items-center justify-between">
            <label className="text-xs" style={{ color: 'var(--aegis-muted)' }}>Show UTC alongside</label>
            <button
              className="px-2 py-1 rounded text-xs"
              style={{
                background: prefs.showUTC ? 'var(--aegis-accent)20' : 'transparent',
                border: '1px solid var(--aegis-border)',
                color: prefs.showUTC ? 'var(--aegis-accent-text)' : 'var(--aegis-muted)',
              }}
              onClick={() => setPrefs({ showUTC: !prefs.showUTC })}
            >{prefs.showUTC ? 'On' : 'Off'}</button>
          </div>

          {/* Preview */}
          <div className="pt-2 border-t" style={{ borderColor: 'var(--aegis-border)' }}>
            <span className="text-xs" style={{ color: 'var(--aegis-muted)' }}>Preview: </span>
            <span className="text-xs font-mono" style={{ color: 'var(--aegis-text)' }}>
              {formatClock(new Date())}
            </span>
          </div>
        </div>
      </div>

      {/* Device Table Columns */}
      <div className="card mt-4">
        <h3 className="card-title">Device Table</h3>
        <div className="grid grid-cols-1 gap-4 mt-3">
          <div className="flex items-center justify-between">
            <div>
              <label className="text-xs" style={{ color: 'var(--aegis-muted)' }}>Country of Origin column</label>
              <div className="text-[10px] mt-0.5" style={{ color: 'var(--aegis-border)' }}>
                Based on vendor registration country (OUI). May not reflect where the device was manufactured.
              </div>
            </div>
            <button
              className="px-2 py-1 rounded text-xs"
              style={{
                background: showCountry ? 'var(--aegis-accent)20' : 'transparent',
                border: '1px solid var(--aegis-border)',
                color: showCountry ? 'var(--aegis-accent-text)' : 'var(--aegis-muted)',
              }}
              onClick={toggleCountry}
            >{showCountry ? 'On' : 'Off'}</button>
          </div>
        </div>
      </div>
    </>
  )
}
