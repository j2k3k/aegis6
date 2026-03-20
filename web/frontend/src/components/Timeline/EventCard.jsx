import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'

const TYPE_STYLES = {
  alert: { border: 'var(--aegis-danger)', icon: '▲', badge: 'ALERT' },
  rule: { border: 'var(--aegis-warning)', icon: '◎', badge: 'RULE' },
  ai: { border: 'var(--aegis-purple)', icon: '◆', badge: 'AI' },
  note: { border: 'var(--aegis-success)', icon: '●', badge: 'NOTE' },
  p2p: { border: 'var(--aegis-muted)', icon: '⇌', badge: 'P2P' },
}

function formatTime(ts) {
  if (!ts) return ''
  try {
    const d = new Date(ts)
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  } catch {
    return String(ts).slice(11, 19)
  }
}

function MacLabel({ mac, vendor, onClick }) {
  if (!mac) return null
  const v = vendor && vendor !== 'Unknown' ? vendor : null
  return (
    <span className="font-mono text-[10px] cursor-pointer hover:underline"
          style={{ color: 'var(--aegis-accent)' }}
          onClick={() => onClick(mac)}>
      {mac}{v && <span style={{ color: 'var(--aegis-muted)', fontFamily: 'inherit' }}> ({v})</span>}
    </span>
  )
}

export function EventCard({ event }) {
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)

  const style = TYPE_STYLES[event.eventType] || TYPE_STYLES.alert

  const handleMacClick = (mac) => {
    if (!mac) return
    selectDevice(mac)
    setSelectedMacFilter(mac)
  }

  return (
    <div className="flex text-xs px-3 py-2"
         style={{ borderLeft: `3px solid ${style.border}`, borderBottom: '1px solid var(--aegis-border)' }}>
      {/* Icon */}
      <div className="shrink-0 w-5 pt-0.5 text-center" style={{ color: style.border }}>
        {style.icon}
      </div>

      {/* Content */}
      <div className="flex-1 min-w-0 ml-1.5">
        <div className="flex items-center gap-1.5 mb-0.5">
          <span className="px-1 py-0 rounded text-[9px] font-bold uppercase"
                style={{ background: style.border, color: '#fff' }}>
            {style.badge}
          </span>
          <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
            {formatTime(event.timestamp || event.sortTime)}
          </span>
        </div>

        {event.eventType === 'alert' && (
          <>
            <div className="flex items-center gap-1.5">
              <span className="font-medium" style={{ color: 'var(--aegis-danger)' }}>{event.anomaly_type}</span>
              {event.severity && (
                <span className="px-1 rounded text-[9px]"
                      style={{
                        background: event.severity === 'CRITICAL' || event.severity >= 4 ? 'var(--aegis-danger)' : 'var(--aegis-warning)',
                        color: '#fff',
                      }}>
                  {typeof event.severity === 'string' ? event.severity : `SEV ${event.severity}`}
                </span>
              )}
            </div>
            <MacLabel mac={event.bssid} vendor={event.vendor} onClick={handleMacClick} />
            {event.details && (
              <div className="mt-0.5" style={{ color: 'var(--aegis-muted)', wordBreak: 'break-word' }}>{event.details}</div>
            )}
          </>
        )}

        {event.eventType === 'ai' && (
          <div style={{ color: 'var(--aegis-text)' }}>
            {event.finding || event.text || event.details || JSON.stringify(event).substring(0, 120)}
          </div>
        )}

        {event.eventType === 'note' && (
          <>
            {event.operator && (
              <span className="font-bold mr-1">{event.operator}:</span>
            )}
            <span>{event.note}</span>
          </>
        )}

        {event.eventType === 'p2p' && (
          <div className="flex items-center gap-1 flex-wrap">
            <MacLabel mac={event.device_a} vendor={event.vendor_a} onClick={handleMacClick} />
            <span style={{ color: 'var(--aegis-muted)' }}>⇌</span>
            <MacLabel mac={event.device_b} vendor={event.vendor_b} onClick={handleMacClick} />
            {event.action_type && (
              <span className="px-1 rounded text-[9px]" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                {event.action_type}
              </span>
            )}
            {event.duration_sec != null && (
              <span style={{ color: 'var(--aegis-muted)' }}>{event.duration_sec}s</span>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
