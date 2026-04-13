import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { filterChainsByMac, filterLinksByMac, filterClustersByMac, filterRotationsByMac, filterAlertsByMac } from '../../utils/investigateFilters'
import { IdentityCard } from './IdentityCard'
import { ThreatCard } from './ThreatCard'
import { IdentityGraphCard } from './IdentityGraphCard'
import { SignalCard } from './SignalCard'

/**
 * Default investigation view: 4 dense cards stacked vertically.
 * Most investigations never leave this -- everything at a glance.
 */
export function OverviewPane({ target, onNavigate }) {
  const detail = useDeviceStore(s => s.selectedDetail)
  const attackChains = useEventStore(s => s.attackChains)
  const alerts = useEventStore(s => s.alerts)
  const crossProtocol = useEventStore(s => s.crossProtocol)
  const bleClusters = useEventStore(s => s.bleClusters)
  const probeIntel = useEventStore(s => s.probeIntel)

  if (!detail) {
    return (
      <div className="flex items-center justify-center py-12" style={{ color: 'var(--aegis-muted)' }}>
        Loading device data...
      </div>
    )
  }

  const mac = target.id
  const entityChains = filterChainsByMac(attackChains, mac)
  const entityAlerts = filterAlertsByMac(alerts, mac)
  const entityLinks = filterLinksByMac(crossProtocol, mac)
  const entityClusters = filterClustersByMac(bleClusters, mac)
  const entityRotations = filterRotationsByMac(probeIntel, mac)

  return (
    <div className="overview-pane">
      <IdentityCard detail={detail} />
      <ThreatCard
        chains={entityChains}
        alerts={entityAlerts.slice(0, 5)}
        deauth={detail.deauth_stats}
        totalAlertCount={entityAlerts.length}
        risk={detail.risk}
        onNavigate={onNavigate}
      />
      <IdentityGraphCard
        links={entityLinks}
        clusters={entityClusters}
        rotations={entityRotations}
        onNavigate={onNavigate}
      />
      <SignalCard detail={detail} />
    </div>
  )
}
