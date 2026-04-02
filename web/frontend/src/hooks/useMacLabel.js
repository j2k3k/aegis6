import { useDeviceStore } from '../stores/deviceStore'
import { resolveLabel } from '../utils/macLabel'

/**
 * Returns a resolver function bound to the current device history.
 * Usage: const resolve = useMacLabel(); const info = resolve('AA:BB:CC:DD:EE:FF')
 */
export function useMacLabel() {
  const history = useDeviceStore(s => s.deviceHistory)
  return (mac) => resolveLabel(mac, history)
}
