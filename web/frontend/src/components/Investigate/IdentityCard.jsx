import { BanditBadge } from '../DevicePanel/DetailWidgets'
import { bandLabel } from '../../utils/wifi'

/**
 * Identity card: who is this device?
 * MAC, vendor, SSID, security, channel, WiFi gen, risk, bandit badge.
 */
export function IdentityCard({ detail }) {
  const risk = detail.risk?.score ?? detail.risk ?? 0
  const bandit = detail.bandit

  return (
    <div className="card identity-card">
      <h3 className="card-title">Identity</h3>
      <div className="grid grid-cols-2 gap-x-4 gap-y-1">
        <Field label="MAC" value={detail.bssid} mono />
        <Field label="Vendor" value={detail.vendor || 'Unknown'} />
        <Field label="SSID" value={detail.ssid || detail.last_ssid || 'Hidden'} />
        <Field label="Security" value={detail.security || 'Open'} />
        <Field label="Channel" value={detail.channel ? `${detail.channel} (${bandLabel(detail.channel)})` : '--'} />
        <Field label="WiFi Gen" value={detail.he_capable ? 'WiFi 6' : 'Legacy'} />
      </div>
      {(bandit || risk > 0) && (
        <div className="flex items-center gap-2 mt-3">
          {bandit && <BanditBadge type={bandit.type} confidence={bandit.confidence} />}
          {risk > 0 && (
            <span className="text-xs" style={{ color: 'var(--aegis-muted)' }}>
              Risk: {risk}/100
            </span>
          )}
        </div>
      )}
    </div>
  )
}

function Field({ label, value, mono }) {
  return (
    <div className="flex items-baseline gap-2 text-xs">
      <span style={{ color: 'var(--aegis-muted)', minWidth: 60 }}>{label}</span>
      <span style={{ color: 'var(--aegis-text)', fontFamily: mono ? "'JetBrains Mono', monospace" : 'inherit' }}>
        {value}
      </span>
    </div>
  )
}
