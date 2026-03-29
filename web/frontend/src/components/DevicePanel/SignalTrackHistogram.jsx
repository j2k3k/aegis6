/**
 * SignalTrackHistogram — Sprint 4
 * Visualizes RSSI distribution with DBSCAN cluster markers.
 * Shows bimodal/multimodal signal patterns indicating evil twin.
 *
 * Props:
 *   signalTracks: { track_count, clusters, histogram, max_separation, is_multi_track, ... }
 */

const BAR_HEIGHT = 60
const BAR_PAD = 2

const CLUSTER_COLORS = [
  'var(--aegis-accent)',
  'var(--aegis-danger)',
  'var(--aegis-warning)',
  'var(--aegis-cyan)',
]

export function SignalTrackHistogram({ signalTracks }) {
  if (!signalTracks || !signalTracks.histogram?.length) return null

  const { histogram, clusters, is_multi_track, max_separation, track_count, sample_count } = signalTracks
  const maxCount = Math.max(...histogram.map(h => h.count), 1)
  const minBin = histogram[0]?.bin_center ?? -100
  const maxBin = histogram[histogram.length - 1]?.bin_center ?? -20
  const range = maxBin - minBin || 1
  const W = 220

  // Map cluster centers to x positions
  const clusterXs = (clusters || []).map(c => ((c.center - minBin) / range) * W)

  return (
    <div style={{ marginBottom: 12 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
        <div style={{ fontSize: 10, fontWeight: 600, color: 'var(--aegis-muted)' }}>Signal Distribution</div>
        {is_multi_track && (
          <span style={{
            fontSize: 9, fontWeight: 700, padding: '1px 5px', borderRadius: 3,
            background: 'color-mix(in srgb, var(--aegis-danger) 15%, transparent)',
            color: 'var(--aegis-danger)',
            border: '1px solid color-mix(in srgb, var(--aegis-danger) 30%, transparent)',
          }}>
            MULTI-TRACK
          </span>
        )}
      </div>

      <svg width={W} height={BAR_HEIGHT + 24} viewBox={`0 0 ${W} ${BAR_HEIGHT + 24}`}>
        {/* Histogram bars */}
        {histogram.map((h, i) => {
          const x = ((h.bin_center - minBin) / range) * W
          const barW = Math.max(2, W / histogram.length - BAR_PAD)
          const barH = (h.count / maxCount) * BAR_HEIGHT

          // Color bar by which cluster it belongs to (if any)
          let color = 'var(--aegis-border)'
          if (clusters) {
            for (let ci = 0; ci < clusters.length; ci++) {
              const c = clusters[ci]
              if (h.bin_center >= c.min - 1 && h.bin_center <= c.max + 1) {
                color = CLUSTER_COLORS[ci % CLUSTER_COLORS.length]
                break
              }
            }
          }

          return h.count > 0 ? (
            <rect key={i}
              x={x - barW / 2} y={BAR_HEIGHT - barH}
              width={barW} height={barH}
              fill={color} fillOpacity={0.7}
              rx={1}
            />
          ) : null
        })}

        {/* Cluster center markers */}
        {(clusters || []).map((c, i) => {
          const x = ((c.center - minBin) / range) * W
          const color = CLUSTER_COLORS[i % CLUSTER_COLORS.length]
          return (
            <g key={i}>
              <line x1={x} y1={0} x2={x} y2={BAR_HEIGHT}
                stroke={color} strokeWidth={1.5} strokeDasharray="3,2" />
              <circle cx={x} cy={BAR_HEIGHT + 8} r={3} fill={color} />
              <text x={x} y={BAR_HEIGHT + 20} fill={color}
                fontSize={7} fontWeight={700} textAnchor="middle">
                {c.center}
              </text>
            </g>
          )
        })}

        {/* X-axis labels */}
        <text x={0} y={BAR_HEIGHT + 20} fill="var(--aegis-muted)" fontSize={7} textAnchor="start">
          {minBin}
        </text>
        <text x={W} y={BAR_HEIGHT + 20} fill="var(--aegis-muted)" fontSize={7} textAnchor="end">
          {maxBin}
        </text>
        <text x={W / 2} y={BAR_HEIGHT + 20} fill="var(--aegis-muted)" fontSize={6} textAnchor="middle">
          dBm
        </text>
      </svg>

      {/* Cluster info */}
      {track_count > 0 && (
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 2 }}>
          {(clusters || []).map((c, i) => (
            <div key={i} style={{
              fontSize: 9, padding: '2px 6px', borderRadius: 3,
              background: 'var(--aegis-bg)',
              border: `1px solid ${CLUSTER_COLORS[i % CLUSTER_COLORS.length]}`,
              color: CLUSTER_COLORS[i % CLUSTER_COLORS.length],
            }}>
              Track {i + 1}: {c.center} dBm ({c.size} samples, {c.pct}%)
            </div>
          ))}
        </div>
      )}

      {is_multi_track && (
        <div style={{ fontSize: 9, color: 'var(--aegis-danger)', marginTop: 4, fontWeight: 600 }}>
          {max_separation}dB separation — possible evil twin or co-channel spoofing
        </div>
      )}
    </div>
  )
}
