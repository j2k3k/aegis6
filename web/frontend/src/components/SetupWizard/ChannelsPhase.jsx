import * as PS from '../panelStyles'

export function ChannelsPhase({
  channelData,
  channelLoading,
}) {
  if (!channelData && channelLoading) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div style={{ textAlign: 'center', padding: '4px 0' }}>
          <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
            Channel Activity
          </h2>
        </div>
        <div style={{ textAlign: 'center', padding: '20px 0', color: 'var(--aegis-muted)', fontSize: 12 }}>
          Loading channel data...
        </div>
      </div>
    )
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ textAlign: 'center', padding: '4px 0' }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
          Channel Activity
        </h2>
        <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 440, margin: '0 auto' }}>
          Overview of RF activity by channel. This helps you understand your environment before the infrastructure scan.
        </p>
      </div>

      {/* Channel hop warning */}
      <div style={{
        display: 'flex', gap: 10, padding: '10px 14px', borderRadius: 8,
        border: '1px solid color-mix(in srgb, var(--aegis-warning) 30%, transparent)',
        background: 'color-mix(in srgb, var(--aegis-warning) 5%, transparent)',
      }}>
        <span style={{ color: 'var(--aegis-warning)', fontWeight: 700, flexShrink: 0 }}>~</span>
        <p style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.5, margin: 0 }}>
          Channel counts reflect devices observed so far. APs that hop channels or use DFS may
          appear on different channels between scans. Use this as a rough guide, not an exact map.
        </p>
      </div>

      {!channelData || channelData.channels.length === 0 ? (
        <div style={{ textAlign: 'center', padding: '20px 0', color: 'var(--aegis-muted)', fontSize: 12 }}>
          No channel data yet — start monitoring or run a scan first.
        </div>
      ) : (
        <>
          {/* Group by band */}
          {['2.4GHz', '5GHz', '6GHz'].map(band => {
            const chans = channelData.channels.filter(c => c.band === band)
            if (chans.length === 0) return null
            const maxCount = Math.max(...chans.map(c => c.ap_count), 1)
            return (
              <div key={band} style={PS.card}>
                <div style={{
                  padding: '8px 14px', fontSize: 11, fontWeight: 700,
                  color: 'var(--aegis-text)', borderBottom: '1px solid var(--aegis-border)',
                  textTransform: 'uppercase', letterSpacing: '0.5px',
                }}>{band} — {chans.length} channel{chans.length !== 1 ? 's' : ''} active</div>
                <div style={{ padding: '8px 14px' }}>
                  {chans.map(ch => (
                    <div key={ch.channel} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                      <span style={{
                        fontSize: 10, fontWeight: 600, width: 32, textAlign: 'right',
                        color: 'var(--aegis-text)', fontVariantNumeric: 'tabular-nums',
                      }}>ch{ch.channel}</span>
                      <div style={{ flex: 1, height: 12, borderRadius: 3, background: 'var(--aegis-bg2)', overflow: 'hidden' }}>
                        <div style={{
                          height: '100%', borderRadius: 3,
                          width: `${(ch.ap_count / maxCount) * 100}%`,
                          background: band === '6GHz' ? 'var(--aegis-cyan)' : band === '5GHz' ? 'var(--aegis-accent)' : 'var(--aegis-success)',
                        }} />
                      </div>
                      <span style={{ fontSize: 10, color: 'var(--aegis-muted)', width: 20, textAlign: 'right', fontVariantNumeric: 'tabular-nums' }}>
                        {ch.ap_count}
                      </span>
                      <span style={{
                        fontSize: 9, color: 'var(--aegis-muted)', width: 80,
                        overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                      }}>{ch.ssids.slice(0, 2).join(', ')}</span>
                    </div>
                  ))}
                </div>
              </div>
            )
          })}

          {/* Currently configured */}
          {channelData.configured && (
            <div style={{ fontSize: 10, color: 'var(--aegis-muted)', padding: '4px 0' }}>
              Monitoring: 2.4GHz [{channelData.configured.channels_2g?.join(', ')}]
              {channelData.configured.channels_5g?.length > 0 && `, 5GHz [${channelData.configured.channels_5g.length} channels]`}
              {channelData.configured.enable_6g && channelData.configured.channels_6g?.length > 0 && `, 6GHz [${channelData.configured.channels_6g.length} channels]`}
            </div>
          )}
        </>
      )}
    </div>
  )
}
