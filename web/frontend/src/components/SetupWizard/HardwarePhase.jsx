import * as PS from '../panelStyles'
import { IconWifi, IconBluetooth, IconMapPin, IconCheck, IconWarning, IconDash } from '../Icons'

const S = {
  statusRow: {
    display: 'flex', alignItems: 'center', gap: 10,
    padding: '10px 14px',
  },
}

export function HardwarePhase({
  hwDetected,
  hwLoading,
  hwConfigured,
  hwMsg,
  onRetryDetect,
  onAutoConfig,
}) {
  const wifiCount = Array.isArray(hwDetected?.wifi) ? hwDetected.wifi.length : 0
  const bleCount = Array.isArray(hwDetected?.ble) ? hwDetected.ble.length : 0
  const gpsFound = hwDetected?.gps?.found

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ textAlign: 'center', padding: '4px 0' }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
          Hardware Detection
        </h2>
        <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 420, margin: '0 auto' }}>
          Aegis-6 scans your system for WiFi, Bluetooth, and GPS capabilities.
        </p>
      </div>

      {hwLoading && (
        <div style={{ textAlign: 'center', padding: '20px 0', color: 'var(--aegis-muted)', fontSize: 12 }}>
          Detecting hardware...
        </div>
      )}

      {hwDetected && !hwLoading && (
        <>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {/* WiFi */}
            <div style={PS.card}>
              <div style={S.statusRow}>
                <IconWifi size={20} style={{ flexShrink: 0 }} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)' }}>
                    WiFi
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--aegis-muted)', marginTop: 2 }}>
                    {wifiCount === 0
                      ? 'No WiFi adapters detected'
                      : `${wifiCount} adapter${wifiCount !== 1 ? 's' : ''} available`}
                  </div>
                </div>
                <div style={{
                  fontSize: 11, fontWeight: 600,
                  color: wifiCount > 0 ? 'var(--aegis-success)' : 'var(--aegis-warning)',
                  display: 'flex', alignItems: 'center',
                }}>
                  {wifiCount > 0 ? <IconCheck size={14} /> : <IconWarning size={14} />}
                </div>
              </div>
              {hwDetected.wifi && hwDetected.wifi.length > 0 && (
                <div style={{ padding: '8px 14px', borderTop: '1px solid var(--aegis-border)', fontSize: 10 }}>
                  {hwDetected.wifi.map((w, i) => (
                    <div key={i} style={{ color: 'var(--aegis-muted)', marginBottom: i < hwDetected.wifi.length - 1 ? 4 : 0 }}>
                      {w.name || w.interface || `WiFi ${i + 1}`}
                      {w.mac && ` (${w.mac})`}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Bluetooth */}
            <div style={PS.card}>
              <div style={S.statusRow}>
                <IconBluetooth size={20} style={{ flexShrink: 0 }} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)' }}>
                    Bluetooth
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--aegis-muted)', marginTop: 2 }}>
                    {bleCount === 0
                      ? 'No Bluetooth adapters detected'
                      : `${bleCount} adapter${bleCount !== 1 ? 's' : ''} available`}
                  </div>
                </div>
                <div style={{
                  fontSize: 11, fontWeight: 600,
                  color: bleCount > 0 ? 'var(--aegis-success)' : 'var(--aegis-muted)',
                  display: 'flex', alignItems: 'center',
                }}>
                  {bleCount > 0 ? <IconCheck size={14} /> : <IconDash size={14} />}
                </div>
              </div>
              {hwDetected.ble && hwDetected.ble.length > 0 && (
                <div style={{ padding: '8px 14px', borderTop: '1px solid var(--aegis-border)', fontSize: 10 }}>
                  {hwDetected.ble.map((b, i) => (
                    <div key={i} style={{ color: 'var(--aegis-muted)', marginBottom: i < hwDetected.ble.length - 1 ? 4 : 0 }}>
                      {b.name || b.interface || `Bluetooth ${i + 1}`}
                      {b.mac && ` (${b.mac})`}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* GPS */}
            <div style={PS.card}>
              <div style={S.statusRow}>
                <IconMapPin size={20} style={{ flexShrink: 0 }} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)' }}>
                    GPS
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--aegis-muted)', marginTop: 2 }}>
                    {gpsFound ? 'GPS device available' : 'No GPS device detected'}
                  </div>
                </div>
                <div style={{
                  fontSize: 11, fontWeight: 600,
                  color: gpsFound ? 'var(--aegis-success)' : 'var(--aegis-muted)',
                  display: 'flex', alignItems: 'center',
                }}>
                  {gpsFound ? <IconCheck size={14} /> : <IconDash size={14} />}
                </div>
              </div>
            </div>
          </div>

          {hwMsg && (
            <div style={{
              padding: '10px 14px', borderRadius: 6, fontSize: 11,
              background: hwConfigured ? 'color-mix(in srgb, var(--aegis-success) 10%, transparent)' : 'var(--aegis-bg2)',
              color: hwConfigured ? 'var(--aegis-success)' : 'var(--aegis-muted)',
              border: `1px solid ${hwConfigured ? 'var(--aegis-success)' : 'var(--aegis-border)'}`,
              textAlign: 'center',
            }}>
              {hwMsg}
            </div>
          )}
        </>
      )}

      {!hwDetected && !hwLoading && (
        <div style={{
          padding: '16px 14px', borderRadius: 6, fontSize: 11,
          background: 'color-mix(in srgb, var(--aegis-warning) 10%, transparent)',
          color: 'var(--aegis-muted)', border: '1px solid color-mix(in srgb, var(--aegis-warning) 40%, transparent)',
          textAlign: 'center',
        }}>
          {hwMsg || 'Hardware detection failed. Please try again or proceed without detection.'}
        </div>
      )}
    </div>
  )
}
