import * as PS from '../panelStyles'
import { IconClipboard, IconCheck, IconWarning } from '../Icons'

export function OUIPhase({
  ouiStatus,
  ouiDownloading,
  onDownload,
}) {
  const sizeMB = ouiStatus?.size_bytes ? (ouiStatus.size_bytes / 1024 / 1024).toFixed(1) : 0
  const entriesK = ouiStatus?.entries ? (ouiStatus.entries / 1000).toFixed(0) : 0

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ textAlign: 'center', padding: '4px 0' }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
          Vendor Database
        </h2>
        <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 420, margin: '0 auto' }}>
          IEEE OUI (Organizationally Unique Identifier) database maps MAC addresses to vendors.
          Refresh for the latest vendor information.
        </p>
      </div>

      {!ouiStatus ? (
        <div style={{ textAlign: 'center', padding: '20px 0', color: 'var(--aegis-muted)', fontSize: 12 }}>
          Loading OUI status...
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div style={PS.card}>
            <div style={{ padding: '16px 14px' }}>
              <div style={{ display: 'flex', alignItems: 'flex-start', gap: 12, marginBottom: 12 }}>
                <IconClipboard size={24} style={{ flexShrink: 0 }} />
                <div style={{ flex: 1 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 6 }}>
                    {ouiStatus.last_updated
                      ? `Last updated: ${new Date(ouiStatus.last_updated).toLocaleDateString()}`
                      : 'Never updated'}
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--aegis-muted)', lineHeight: 1.5 }}>
                    {ouiStatus.entries ? `${entriesK}k+ vendor entries · ${sizeMB} MB` : 'No database loaded'}
                  </div>
                </div>
                <div style={{
                  fontSize: 11, fontWeight: 600,
                  color: ouiStatus.entries > 0 ? 'var(--aegis-success)' : 'var(--aegis-warning)',
                  display: 'flex', alignItems: 'center',
                }}>
                  {ouiStatus.entries > 0 ? <IconCheck size={14} /> : <IconWarning size={14} />}
                </div>
              </div>

              <p style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5, margin: 0, marginBottom: 12 }}>
                Aegis-6 uses this database to identify devices by their MAC address prefix. A fresh database
                helps accurately recognize new and legacy equipment.
              </p>

              <button onClick={onDownload} disabled={ouiDownloading} style={{
                ...PS.btnPrimary,
                width: '100%',
                padding: '10px 0',
                opacity: ouiDownloading ? 0.6 : 1,
                cursor: ouiDownloading ? 'not-allowed' : 'pointer',
              }}>
                {ouiDownloading ? 'Downloading...' : 'Download Latest Database'}
              </button>
            </div>
          </div>

          <div style={{
            fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5,
            padding: '10px 0', textAlign: 'center',
          }}>
            The database is ~{sizeMB} MB and will be cached locally.
          </div>
        </div>
      )}
    </div>
  )
}
