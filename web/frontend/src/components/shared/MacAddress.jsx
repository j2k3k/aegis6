import { useMacLabel } from '../../hooks/useMacLabel'

/**
 * Universal MAC address display component.
 * Every MAC in the UI renders through this -- no raw MAC strings anywhere.
 *
 * Props:
 *   mac       - MAC address string
 *   compact   - true: short MAC + label inline. false: full MAC + sublabel block.
 *   clickable - true: renders as a link that calls onNavigate
 *   onNavigate - callback(type, id) to push onto investigate stack
 */
export function MacAddress({ mac, compact = false, clickable = false, onNavigate }) {
  const resolve = useMacLabel()
  const info = resolve(mac)

  const handleClick = clickable
    ? (e) => { e.stopPropagation(); onNavigate('device', info.mac) }
    : undefined

  const handleKeyDown = clickable
    ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onNavigate('device', info.mac) } }
    : undefined

  if (compact) {
    return (
      <span
        className={clickable ? 'mac-link' : 'mac-static'}
        onClick={handleClick}
        onKeyDown={handleKeyDown}
        role={clickable ? 'button' : undefined}
        tabIndex={clickable ? 0 : undefined}
        title={`${info.mac}${info.vendor ? ' / ' + info.vendor : ''}`}
      >
        <span className="mac-hex">{info.short}</span>
        {info.label !== info.short && (
          <span className="mac-label"> ({info.label})</span>
        )}
      </span>
    )
  }

  return (
    <div
      className={clickable ? 'mac-block-link' : 'mac-block'}
      onClick={handleClick}
      onKeyDown={handleKeyDown}
      role={clickable ? 'button' : undefined}
      tabIndex={clickable ? 0 : undefined}
    >
      <div className="mac-hex-full">{info.mac}</div>
      {(info.vendor || info.ssid || info.name) && (
        <div className="mac-sublabel">
          {[info.name, info.ssid, info.vendor].filter(Boolean).join(' / ')}
        </div>
      )}
    </div>
  )
}
