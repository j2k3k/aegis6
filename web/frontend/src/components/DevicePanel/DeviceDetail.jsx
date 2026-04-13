/**
 * DeviceDetail — expanded detail panel for a selected device.
 *
 * Sub-components: SignalCharts, DetailWidgets
 */
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { useState } from 'react'
import { showToast } from '../ActionToast'
import { SignalSparkline, JitterSparkline } from './SignalCharts'
import {
  BanditBadge, DeauthStats, CrossProtocolLinks,
  RiskBreakdown, Indicator, ActionButton,
} from './DetailWidgets'
import { muteOui, setDeviceName, copyMac } from '../../hooks/useDeviceActions'
import { addItemToInvestigation } from '../../hooks/useInvestigationActions'
import { BearingDisplay } from './BearingDisplay'
import { SignalTrackHistogram } from './SignalTrackHistogram'

export function DeviceDetail() {
  const selectedBssid = useDeviceStore(s => s.selectedBssid)
  const detail = useDeviceStore(s => s.selectedDetail)
  const authorizedBssids = useDeviceStore(s => s.authorizedBssids)
  const mutedSsids = useDeviceStore(s => s.mutedSsids)
  const toggleAuthorize = useDeviceStore(s => s.toggleAuthorize)
  const toggleMuteSsid = useDeviceStore(s => s.toggleMuteSsid)
  const investigations = useEventStore(s => s.investigations)
  const [nameInput, setNameInput] = useState('')
  const [showNameInput, setShowNameInput] = useState(false)
  const [showInvPicker, setShowInvPicker] = useState(false)
  const [addingToInv, setAddingToInv] = useState(false)

  if (!selectedBssid) return null

  if (!detail) {
    return (
      <div className="px-4 py-6 text-center text-xs border-t"
           style={{ borderColor: 'var(--aegis-border)', color: 'var(--aegis-muted)', background: 'var(--aegis-bg3)' }}>
        Loading device detail...
      </div>
    )
  }

  const isPartial = detail._partial

  const risk = detail.risk
  const airsnitch = detail.airsnitch || {}
  const isAuthorized = authorizedBssids.has(selectedBssid?.toUpperCase()) || detail.is_authorized
  const ssid = detail.ssid || detail.last_ssid || ''
  const isSsidMuted = ssid ? mutedSsids.has(ssid) : false
  const bandit = detail.bandit
  const deauth = detail.deauth_stats
  const xproto = detail.cross_protocol

  const handleSetName = async () => {
    const ok = await setDeviceName(selectedBssid, nameInput)
    if (ok) { setShowNameInput(false); setNameInput('') }
  }

  const handleMuteOui = () => muteOui(selectedBssid)

  const handleToggleAuthorize = async () => {
    const ok = await toggleAuthorize(selectedBssid)
    showToast(ok ? (isAuthorized ? 'Device unauthorized' : 'Device authorized') : 'Authorization failed', ok ? 'success' : 'error')
  }

  const handleToggleMuteSsid = async () => {
    if (!ssid) return
    const ok = await toggleMuteSsid(ssid)
    showToast(ok ? (isSsidMuted ? `Unmuted ${ssid}` : `Muted ${ssid}`) : 'Mute failed', ok ? 'success' : 'error')
  }

  const handleCopyMac = () => copyMac(selectedBssid)

  const openInvestigations = investigations.filter(i => i.status !== 'closed')

  const handleAddToInvestigation = async (invId) => {
    setAddingToInv(true)
    const label = detail.custom_name || detail.vendor || selectedBssid
    await addItemToInvestigation(invId, {
      item_type: 'device',
      item_id: selectedBssid,
      item_label: label,
      gather_correlations: true,
    })
    setAddingToInv(false)
    setShowInvPicker(false)
  }

  return (
    <div className="px-3 py-3 text-xs" style={{ background: 'var(--aegis-bg3)' }}>
      {/* Partial-data loading bar */}
      {isPartial && (
        <div className="h-0.5 mb-1 rounded overflow-hidden" style={{ background: 'var(--aegis-border)' }}>
          <div className="h-full" style={{
            background: 'var(--aegis-cyan)', width: '40%',
            animation: 'indeterminate-bar 1.5s ease-in-out infinite',
          }} />
          <style>{`@keyframes indeterminate-bar { 0% { margin-left: 0%; width: 30%; } 50% { margin-left: 40%; width: 50%; } 100% { margin-left: 100%; width: 10%; } }`}</style>
        </div>
      )}

      {/* Device identity header */}
      <div className="mb-3 pb-2 border-b" style={{ borderColor: 'var(--aegis-border)' }}>
        <div className="text-sm font-bold mb-0.5" style={{ color: 'var(--aegis-text)' }}>
          {detail.vendor || detail.custom_name || 'Unknown Vendor'}
        </div>
        {ssid && ssid !== '<hidden>' && (
          <div className="text-[11px] mb-0.5" style={{ color: 'var(--aegis-muted)' }}>
            SSID: <span style={{ color: 'var(--aegis-text)' }}>{ssid}</span>
          </div>
        )}
        {detail.custom_name && detail.vendor && (
          <div className="text-[11px] mb-0.5" style={{ color: 'var(--aegis-muted)' }}>
            Name: <span style={{ color: 'var(--aegis-text)' }}>{detail.custom_name}</span>
          </div>
        )}
        <div className="flex items-center gap-1.5 mt-1 flex-wrap">
          {isAuthorized && (
            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold"
                  style={{ background: 'var(--aegis-success)', color: 'var(--aegis-on-color)' }}>AUTHORIZED</span>
          )}
          {isSsidMuted && (
            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold"
                  style={{ background: 'var(--aegis-muted)', color: 'var(--aegis-on-color)' }}>SSID MUTED</span>
          )}
          {detail.he_capable && (
            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold"
                  style={{ background: 'var(--aegis-cyan)', color: 'var(--aegis-on-color)' }}>WiFi 6</span>
          )}
          {detail.device_type === 'ble' || detail.type === 'ble' ? (
            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold"
                  style={{ background: 'var(--aegis-info)', color: 'var(--aegis-on-color)' }}>BLE</span>
          ) : (
            <span className="px-1.5 py-0.5 rounded text-[9px]"
                  style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
              {detail.security || 'OPEN'}
            </span>
          )}
          {detail.channel && (
            <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>Ch {detail.channel}</span>
          )}
          {bandit && <BanditBadge type={bandit.type} confidence={bandit.confidence} />}
        </div>
      </div>

      {/* Direction Finding */}
      {detail.bearing_deg != null && (
        <BearingDisplay
          bearing_deg={detail.bearing_deg}
          bearing_confidence={detail.bearing_confidence}
          bearing_method={detail.bearing_method}
          bearing_timestamp={detail.bearing_timestamp}
          signal_dbm={detail.signal_dbm}
        />
      )}

      {/* Charts */}
      <SignalSparkline signalHistory={detail.signal_history} />
      <JitterSparkline jitter={detail.beacon_jitter} />

      {/* Signal Track Analysis */}
      {detail.signal_tracks && (
        <SignalTrackHistogram signalTracks={detail.signal_tracks} />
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

      {/* Deauth Statistics */}
      {deauth && (deauth.rate_1m > 0 || deauth.rate_5m > 0 || deauth.rate_15m > 0) && (
        <DeauthStats stats={deauth} />
      )}

      {/* Cross-Protocol Links */}
      {xproto && <CrossProtocolLinks data={xproto} />}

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
        <RiskBreakdown score={risk.score} level={risk.level} reasons={risk.reasons} />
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
              <span className="text-[10px] truncate" style={{ color: 'var(--aegis-muted)' }}>{typeof a.details === 'string' ? a.details : JSON.stringify(a.details)}</span>
            </div>
          ))}
        </div>
      )}

      {/* Action buttons */}
      <div className="mt-3 pt-2 border-t space-y-2" style={{ borderColor: 'var(--aegis-border)' }}>
        <div className="flex items-center gap-2 flex-wrap">
          <ActionButton
            label={isAuthorized ? '\u2713 Authorized' : 'Authorize'}
            onClick={handleToggleAuthorize}
            active={isAuthorized}
            activeColor="var(--aegis-success)"
          />
          {ssid && ssid !== '<hidden>' && (
            <ActionButton
              label={isSsidMuted ? 'Unmute SSID' : 'Mute SSID'}
              onClick={handleToggleMuteSsid}
              active={isSsidMuted}
              activeColor="var(--aegis-muted)"
            />
          )}
          <ActionButton label="Mute OUI" onClick={handleMuteOui} />
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {showNameInput ? (
            <div className="flex items-center gap-1">
              <input aria-label="Device name"
                     value={nameInput} onChange={e => setNameInput(e.target.value)}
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
          <ActionButton label="Copy MAC" onClick={handleCopyMac} />
          <div className="relative">
            <ActionButton
              label={addingToInv ? '...' : '+ Investigation'}
              onClick={() => setShowInvPicker(!showInvPicker)}
            />
            {showInvPicker && (
              <div className="absolute bottom-full left-0 mb-1 z-50 rounded border"
                style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', minWidth: 200 }}>
                {openInvestigations.length === 0 ? (
                  <div className="px-3 py-2 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                    No open investigations. Create one in Dashboard &rarr; Investigations.
                  </div>
                ) : (
                  openInvestigations.map(inv => (
                    <button key={inv.id}
                      onClick={() => handleAddToInvestigation(inv.id)}
                      className="w-full text-left px-3 py-2 text-xs border-b btn-hover-glow"
                      style={{ borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)', background: 'transparent', cursor: 'pointer' }}>
                      <div className="font-medium">{inv.title}</div>
                      <div className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
                        {inv.status === 'in_progress' ? 'In Progress' : inv.status === 'open' ? 'Open' : inv.status} &middot; {inv.item_count || 0} items
                      </div>
                    </button>
                  ))
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
