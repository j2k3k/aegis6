import * as PS from '../panelStyles'
import { IconCheck, IconPlay } from '../Icons'

export function DonePhase({
  isPcap,
  missionName,
  missionSaving,
  missionSaved,
  replayStatus,
  onExportAlerts,
  onExportSignals,
  onMissionNameChange,
  onSaveMission,
  filterSummary,
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 20, padding: '16px 0' }}>
      {isPcap ? (
        <>
          {/* PCAP Replay Status */}
          {replayStatus && (
            <div style={{ width: '100%', maxWidth: 400 }}>
              <div style={{ textAlign: 'center', marginBottom: 20 }}>
                <div style={{
                  width: 80, height: 80, borderRadius: '50%', margin: '0 auto 16px',
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  background: replayStatus.finished ? 'color-mix(in srgb, var(--aegis-success) 10%, transparent)' : 'color-mix(in srgb, var(--aegis-accent) 10%, transparent)',
                  border: `2px solid ${replayStatus.finished ? 'var(--aegis-success)' : 'var(--aegis-accent)'}`,
                }}>
                  {replayStatus.finished ? <IconCheck size={40} /> : <IconPlay size={40} />}
                </div>
                <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
                  {replayStatus.finished ? 'Replay Complete' : 'Replaying Packets'}
                </h2>
                <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, margin: 0 }}>
                  {replayStatus.finished
                    ? 'Your PCAP files have been processed.'
                    : 'Processing captured network traffic...'}
                </p>
              </div>

              {/* Progress bar */}
              {!replayStatus.finished && replayStatus.total_packets > 0 && (
                <div style={{ marginBottom: 20 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'var(--aegis-muted)', marginBottom: 8 }}>
                    <span>Progress</span>
                    <span style={{ fontVariantNumeric: 'tabular-nums' }}>
                      {Math.round((replayStatus.packets_replayed / replayStatus.total_packets) * 100)}%
                    </span>
                  </div>
                  <div style={{
                    width: '100%', height: 8, borderRadius: 4, background: 'var(--aegis-bg)',
                    overflow: 'hidden',
                  }}>
                    <div style={{
                      height: '100%', borderRadius: 4, background: 'var(--aegis-accent)',
                      transition: 'width 0.3s ease',
                      width: `${Math.round((replayStatus.packets_replayed / replayStatus.total_packets) * 100)}%`,
                    }} />
                  </div>
                </div>
              )}

              {/* Stats row */}
              <div style={{ display: 'flex', gap: 16, justifyContent: 'center', marginBottom: replayStatus.finished ? 12 : 0 }}>
                {[
                  { label: 'Packets', val: replayStatus.packets_replayed?.toLocaleString() },
                  { label: 'Errors', val: replayStatus.errors },
                  { label: 'Speed', val: `${replayStatus.packets_per_sec}/s` },
                  { label: 'Time', val: `${replayStatus.elapsed_sec}s` },
                ].map(s => (
                  <div key={s.label} style={{ textAlign: 'center' }}>
                    <div style={{ fontSize: 14, fontWeight: 700, color: 'var(--aegis-text)' }}>{s.val}</div>
                    <div style={{ fontSize: 9, color: 'var(--aegis-muted)', textTransform: 'uppercase' }}>{s.label}</div>
                  </div>
                ))}
              </div>

              {/* Export buttons — only after finished */}
              {replayStatus.finished && (
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    onClick={onExportAlerts}
                    style={{ ...PS.btnGhost, flex: 1, textAlign: 'center', textDecoration: 'none', padding: '8px 0', fontSize: 11, color: 'var(--aegis-accent)', borderColor: 'var(--aegis-accent)' }}
                  >Export Alerts CSV</button>
                  <button
                    onClick={onExportSignals}
                    style={{ ...PS.btnGhost, flex: 1, textAlign: 'center', textDecoration: 'none', padding: '8px 0', fontSize: 11, color: 'var(--aegis-accent)', borderColor: 'var(--aegis-accent)' }}
                  >Export Signals CSV</button>
                </div>
              )}
            </div>
          )}
        </>
      ) : (
        <>
          {/* Live setup completion */}
          <div style={{ width: '100%', maxWidth: 400, textAlign: 'center' }}>
            <div style={{
              width: 80, height: 80, borderRadius: '50%', margin: '0 auto 16px',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              background: 'color-mix(in srgb, var(--aegis-success) 10%, transparent)',
              border: '2px solid var(--aegis-success)',
            }}>
              <IconCheck size={40} />
            </div>
            <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
              Setup Complete
            </h2>
            <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, margin: 0 }}>
              Your infrastructure has been authorized and monitoring is active.
            </p>
          </div>

          {/* Save as mission */}
          <div style={{ ...PS.card, padding: '14px 18px', width: '100%', maxWidth: 400 }}>
            <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 8 }}>
              Save as Mission Profile
            </div>
            <p style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.4, margin: '0 0 10px' }}>
              Save this configuration so you can reload it at this location later.
            </p>
            {missionSaved ? (
              <div style={{ fontSize: 11, color: 'var(--aegis-success)', fontWeight: 600, textAlign: 'center', padding: 8 }}>
                Mission "{missionName}" saved
              </div>
            ) : (
              <div style={{ display: 'flex', gap: 8 }}>
                <input
                  aria-label="Mission name"
                  type="text"
                  value={missionName}
                  onChange={e => onMissionNameChange(e.target.value)}
                  placeholder="e.g. Office-Floor3"
                  style={{
                    flex: 1, padding: '6px 10px', fontSize: 11,
                    background: 'var(--aegis-bg2)', color: 'var(--aegis-text)',
                    border: '1px solid var(--aegis-border)', borderRadius: 6,
                    outline: 'none',
                  }}
                  onKeyDown={e => { if (e.key === 'Enter' && missionName.trim()) onSaveMission() }}
                />
                <button
                  onClick={onSaveMission}
                  disabled={missionSaving || !missionName.trim()}
                  style={{
                    ...PS.btnGhost, padding: '6px 14px', fontSize: 11,
                    opacity: missionSaving || !missionName.trim() ? 0.5 : 1,
                    color: 'var(--aegis-accent)', borderColor: 'var(--aegis-accent)',
                  }}
                >{missionSaving ? 'Saving...' : 'Save'}</button>
              </div>
            )}
          </div>
        </>
      )}

      {filterSummary && (
        <div style={{ ...PS.card, padding: '10px 16px', width: '100%', maxWidth: 400, fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5 }}>
          <div style={{ fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 4, fontSize: 11 }}>
            Collection Filters
          </div>
          <div>
            <strong style={{ color: 'var(--aegis-text)' }}>Frame types:</strong>{' '}
            {filterSummary.frameTypes}
          </div>
          <div>
            <strong style={{ color: 'var(--aegis-text)' }}>Device classes:</strong>{' '}
            {filterSummary.deviceClasses}
          </div>
          <div>
            <strong style={{ color: 'var(--aegis-text)' }}>BLE:</strong>{' '}
            {filterSummary.ble ? 'Enabled' : 'Disabled'}
          </div>
        </div>
      )}

      <div style={{ ...PS.card, padding: '10px 16px', width: '100%', maxWidth: 400, textAlign: 'center', fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5 }}>
        {isPcap
          ? 'Close this wizard to view the dashboard. You can upload and replay more PCAPs from Settings.'
          : 'You can re-run this wizard or adjust settings anytime from the toolbar.'}
      </div>
    </div>
  )
}
