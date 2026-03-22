import { useDeviceStore } from '../../stores/deviceStore'
import { AreaChart, Area, ResponsiveContainer, Tooltip } from 'recharts'
import { useState, useMemo } from 'react'

export function DeviceDetail() {
  const selectedBssid = useDeviceStore(s => s.selectedBssid)
  const detail = useDeviceStore(s => s.selectedDetail)
  const authorizedBssids = useDeviceStore(s => s.authorizedBssids)
  const mutedSsids = useDeviceStore(s => s.mutedSsids)
  const toggleAuthorize = useDeviceStore(s => s.toggleAuthorize)
  const toggleMuteSsid = useDeviceStore(s => s.toggleMuteSsid)
  const [nameInput, setNameInput] = useState('')
  const [showNameInput, setShowNameInput] = useState(false)

  if (!selectedBssid) return null

  if (!detail) {
    return (
      <div className="px-4 py-6 text-center text-xs border-t"
           style={{ borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)', background: 'var(--aegis-bg3)' }}>
        Loading device detail...
      </div>
    )
  }

  const signalData = (detail.signal_history || []).map((v, i) => ({ i, signal: v }))
  const risk = detail.risk
  const airsnitch = detail.airsnitch || {}
  const isAuthorized = authorizedBssids.has(selectedBssid?.toUpperCase()) || detail.is_authorized
  const ssid = detail.ssid || detail.last_ssid || ''
  const isSsidMuted = ssid ? mutedSsids.has(ssid) : false

  const handleSetName = async () => {
    try {
      await fetch('/api/device_names', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mac: selectedBssid, name: nameInput }),
      })
      setShowNameInput(false)
      setNameInput('')
    } catch (err) {
      console.error('[DeviceDetail] set device name failed:', err.message)
    }
  }

  const handleMuteOui = async () => {
    try {
      const prefix = selectedBssid.replace(/[:-]/g, '').substring(0, 6)
      await fetch('/api/oui/mute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prefix }),
      })
    } catch (err) {
      console.error('[DeviceDetail] mute OUI failed:', err.message)
    }
  }

  const copyMac = () => {
    navigator.clipboard?.writeText(selectedBssid)
  }

  return (
    <div className="px-3 py-3 text-xs" style={{ background: 'var(--aegis-bg3)' }}>
      {/* Device identity header */}
      <div className="mb-3 pb-2 border-b" style={{ borderColor: 'var(--aegis-border)' }}>
        {/* Vendor name - prominent */}
        <div className="text-sm font-bold mb-0.5" style={{ color: 'var(--aegis-text)' }}>
          {detail.vendor || detail.custom_name || 'Unknown Vendor'}
        </div>
        {/* SSID */}
        {ssid && ssid !== '<hidden>' && (
          <div className="text-[11px] mb-0.5" style={{ color: 'var(--aegis-muted)' }}>
            SSID: <span style={{ color: 'var(--aegis-text)' }}>{ssid}</span>
          </div>
        )}
        {/* Custom name */}
        {detail.custom_name && detail.vendor && (
          <div className="text-[11px] mb-0.5" style={{ color: 'var(--aegis-muted)' }}>
            Name: <span style={{ color: 'var(--aegis-text)' }}>{detail.custom_name}</span>
          </div>
        )}
        {/* Status badges */}
        <div className="flex items-center gap-1.5 mt-1">
          {isAuthorized && (
            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold"
                  style={{ background: 'var(--aegis-success)', color: '#fff' }}>AUTHORIZED</span>
          )}
          {isSsidMuted && (
            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold"
                  style={{ background: 'var(--aegis-muted)', color: '#fff' }}>SSID MUTED</span>
          )}
          {detail.he_capable && (
            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold"
                  style={{ background: 'var(--aegis-cyan)', color: '#fff' }}>WiFi 6</span>
          )}
          {detail.device_type === 'ble' || detail.type === 'ble' ? (
            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold"
                  style={{ background: 'var(--aegis-info)', color: '#fff' }}>BLE</span>
          ) : (
            <span className="px-1.5 py-0.5 rounded text-[9px]"
                  style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
              {detail.security || 'OPEN'}
            </span>
          )}
          {detail.channel && (
            <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>Ch {detail.channel}</span>
          )}
        </div>
      </div>

      {/* Signal sparkline */}
      {signalData.length > 0 && (
        <div className="mb-3">
          <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>Signal History</div>
          <ResponsiveContainer width="100%" height={60}>
            <AreaChart data={signalData}>
              <defs>
                <linearGradient id="signalGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="var(--aegis-accent)" stopOpacity={0.3}/>
                  <stop offset="95%" stopColor="var(--aegis-accent)" stopOpacity={0}/>
                </linearGradient>
              </defs>
              <Tooltip contentStyle={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)', fontSize: '10px' }}
                       formatter={(v) => [`${v} dBm`, 'Signal']} />
              <Area type="monotone" dataKey="signal" stroke="var(--aegis-accent)" fill="url(#signalGrad)" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Indicator grid */}
      <div className="grid grid-cols-4 gap-2 mb-3">
        <Indicator label="Risk Score" value={risk?.score ?? 0} color={risk?.score >= 40 ? 'var(--aegis-danger)' : 'var(--aegis-success)'} />
        <Indicator label="SN Anomalies" value={airsnitch.sn_anomalies ?? 0} color={airsnitch.sn_anomalies > 0 ? 'var(--aegis-warning)' : 'var(--aegis-muted)'} />
        <Indicator label="RSSI Jumps" value={airsnitch.rssi_jumps ?? 0} color={airsnitch.rssi_jumps > 0 ? 'var(--aegis-warning)' : 'var(--aegis-muted)'} />
        <Indicator label="Multi-BSSID" value={(airsnitch.multi_bssid || []).length} color={(airsnitch.multi_bssid || []).length > 1 ? 'var(--aegis-danger)' : 'var(--aegis-muted)'} />
        <Indicator label="Broadcast/60s" value={airsnitch.broadcast_rate_60s ?? 0} color={airsnitch.broadcast_rate_60s > 10 ? 'var(--aegis-warning)' : 'var(--aegis-muted)'} />
        <Indicator label="Baseline" value={detail.baseline_match === true ? 'MATCH' : detail.baseline_match === false ? 'DEVIANT' : 'N/A'}
                   color={detail.baseline_match === false ? 'var(--aegis-danger)' : detail.baseline_match === true ? 'var(--aegis-success)' : 'var(--aegis-muted)'} />
        <Indicator label="Frames" value={detail.frame_count ?? 0} color="var(--aegis-muted)" />
        <Indicator label="Channels" value={(detail.channels_seen || []).join(', ') || '-'} color="var(--aegis-muted)" />
      </div>

      {/* Network relationships */}
      {(detail.chains?.length > 0 || airsnitch.multi_bssid?.length > 1) && (
        <div className="mb-3">
          <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>Network Relationships</div>
          {detail.chains?.length > 0 && (
            <div className="mb-1">
              <span className="text-[10px]" style={{ color: 'var(--aegis-purple)' }}>
                Chains: {detail.chains.length} correlation{detail.chains.length > 1 ? 's' : ''} detected
              </span>
            </div>
          )}
          {airsnitch.multi_bssid?.length > 1 && (
            <div className="flex flex-wrap gap-1">
              {airsnitch.multi_bssid.map((mac, i) => (
                <span key={i} className="font-mono px-1.5 py-0.5 rounded text-[10px]"
                      style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                  {mac}
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Risk reasons */}
      {risk?.reasons?.length > 0 && (
        <div className="mb-2">
          <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>Risk Factors</div>
          <div className="flex flex-wrap gap-1">
            {risk.reasons.map((r, i) => (
              <span key={i} className="px-1.5 py-0.5 rounded text-[10px]"
                    style={{ background: 'var(--aegis-danger)', color: '#fff', opacity: 0.8 }}>
                {r}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Probed SSIDs */}
      {detail.ssids_probed?.length > 0 && (
        <div className="mb-2">
          <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>Probed SSIDs</div>
          <div className="flex flex-wrap gap-1">
            {detail.ssids_probed.map((s, i) => (
              <span key={i} className="px-1.5 py-0.5 rounded text-[10px]"
                    style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)' }}>
                {s}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Recent alerts */}
      {detail.alerts?.length > 0 && (
        <div className="mb-2">
          <div className="text-[10px] font-medium mb-1" style={{ color: 'var(--aegis-muted)' }}>Recent Alerts</div>
          {detail.alerts.slice(0, 5).map((a, i) => (
            <div key={i} className="flex items-center gap-2 py-0.5" style={{ color: 'var(--aegis-danger)' }}>
              <span className="text-[10px] font-medium">{a.anomaly_type}</span>
              <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>sev:{a.severity}</span>
              <span className="text-[10px] truncate" style={{ color: 'var(--aegis-muted)' }}>{a.details}</span>
            </div>
          ))}
        </div>
      )}

      {/* Action buttons - grouped by category */}
      <div className="mt-3 pt-2 border-t space-y-2" style={{ borderColor: 'var(--aegis-border)' }}>
        {/* Primary actions */}
        <div className="flex items-center gap-2 flex-wrap">
          <ActionButton
            label={isAuthorized ? '✓ Authorized' : 'Authorize'}
            onClick={() => toggleAuthorize(selectedBssid)}
            active={isAuthorized}
            activeColor="var(--aegis-success)"
          />
          {ssid && ssid !== '<hidden>' && (
            <ActionButton
              label={isSsidMuted ? 'Unmute SSID' : 'Mute SSID'}
              onClick={() => toggleMuteSsid(ssid)}
              active={isSsidMuted}
              activeColor="var(--aegis-muted)"
            />
          )}
          <ActionButton label="Mute OUI" onClick={handleMuteOui} />
        </div>

        {/* Secondary actions */}
        <div className="flex items-center gap-2 flex-wrap">
          {showNameInput ? (
            <div className="flex items-center gap-1">
              <input value={nameInput} onChange={e => setNameInput(e.target.value)}
                     className="px-2 py-0.5 rounded border text-[11px] w-24 outline-none"
                     style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}
                     placeholder="Device name"
                     onKeyDown={e => e.key === 'Enter' && handleSetName()} />
              <ActionButton label="Save" onClick={handleSetName} />
              <ActionButton label="Cancel" onClick={() => setShowNameInput(false)} />
            </div>
          ) : (
            <ActionButton label="Set Name" onClick={() => setShowNameInput(true)} />
          )}
          <ActionButton label="Copy MAC" onClick={copyMac} />
        </div>
      </div>
    </div>
  )
}

function Indicator({ label, value, color }) {
  return (
    <div className="flex flex-col items-center p-1.5 rounded"
         style={{ background: 'var(--aegis-bg)' }}>
      <span className="text-sm font-bold" style={{ color }}>{value}</span>
      <span className="text-[9px] mt-0.5" style={{ color: 'var(--aegis-muted)' }}>{label}</span>
    </div>
  )
}

function ActionButton({ label, onClick, active, activeColor }) {
  return (
    <button onClick={onClick}
            className="px-2 py-0.5 rounded border text-[10px] font-medium transition-colors"
            style={{
              background: active ? activeColor : 'var(--aegis-bg)',
              borderColor: active ? activeColor : 'var(--aegis-border)',
              color: active ? '#fff' : 'var(--aegis-text)',
            }}>
      {label}
    </button>
  )
}
