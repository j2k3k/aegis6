import { useUIStore } from '../../stores/uiStore'
import { useMacLabel } from '../../hooks/useMacLabel'

/**
 * Investigation path breadcrumbs.
 * Every stack entry is a clickable link. Current item is bold, not clickable.
 *
 * Example: Monitor / CC:DD:EE (Intel) / 11:22:33 (BLE-Cluster)
 */
export function Breadcrumbs({ stack, onJump }) {
  const enterMonitor = useUIStore(s => s.enterMonitor)
  const resolve = useMacLabel()

  return (
    <nav className="breadcrumbs" aria-label="Investigation path">
      <button className="breadcrumb-item" onClick={enterMonitor}>
        Monitor
      </button>
      {stack.map((entry, i) => {
        const info = resolve(entry.id)
        const isCurrent = i === stack.length - 1
        return (
          <span key={`${entry.type}:${entry.id}:${i}`}>
            <span className="breadcrumb-sep">/</span>
            <button
              className={`breadcrumb-item ${isCurrent ? 'current' : ''}`}
              onClick={() => !isCurrent && onJump(i)}
              disabled={isCurrent}
            >
              {info.short}
              {info.label !== info.short && ` (${info.label})`}
            </button>
          </span>
        )
      })}
    </nav>
  )
}
