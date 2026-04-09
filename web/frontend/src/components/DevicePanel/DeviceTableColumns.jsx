import { IconCheck, IconSignal } from '../Icons'
import { CountryFlag } from './CountryFlag'
import { ROW_HEIGHT, formatAge, riskColor, SignalBars, RiskTrend, DeviceClassIcon, inferDeviceClass, deviceClassColor, DeviceClassCell } from './DeviceTableUtils'
import { severityColor } from '../shared/SeverityBadge'

/**
 * Build column definitions for DeviceTable.
 * Extracted to reduce DeviceTable.jsx size and isolate column rendering logic.
 */
export function buildColumns({ handleCopyMac, signalDisplay, toggleSignalDisplay, xProtoMacs, selectedBssids, toggleSelectBssid, selectAllVisible, clearSelection, visibleBssids, showCountryColumn }) {
  const cols = [
    {
      id: 'select',
      size: 32,
      header: () => {
        const allSelected = visibleBssids?.length > 0 && visibleBssids.every(b => selectedBssids?.has(b?.toUpperCase()))
        const someSelected = selectedBssids?.size > 0
        return (
          <input type="checkbox"
                 checked={allSelected}
                 ref={el => { if (el) el.indeterminate = someSelected && !allSelected }}
                 onChange={() => allSelected ? clearSelection() : selectAllVisible()}
                 style={{ accentColor: 'var(--aegis-accent)', cursor: 'pointer', width: 14, height: 14 }}
                 title={allSelected ? 'Deselect all' : 'Select all visible'}
                 onClick={e => e.stopPropagation()} />
        )
      },
      cell: ({ row }) => {
        const bssid = row.original.bssid?.toUpperCase()
        const checked = selectedBssids?.has(bssid)
        return (
          <input type="checkbox"
                 checked={!!checked}
                 onChange={() => toggleSelectBssid(row.original.bssid)}
                 style={{ accentColor: 'var(--aegis-accent)', cursor: 'pointer', width: 14, height: 14 }}
                 onClick={e => e.stopPropagation()} />
        )
      },
    },
    {
      accessorKey: 'risk',
      header: 'Risk',
      size: 58,
      cell: ({ row }) => {
        const score = row.original.risk
        const prev = row.original.prevRisk
        if (score === 0) {
          return <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>—</span>
        }
        const bg = riskColor(score)
        return (
          <span className="inline-flex items-center">
            <span className="inline-block px-1.5 py-0.5 rounded text-[10px] font-bold text-center"
                  style={{
                    background: bg,
                    color: 'var(--aegis-on-color)',
                    minWidth: '28px',
                    opacity: score >= 70 ? 1 : 0.85,
                    animation: score >= 80 ? 'pulse 1.5s infinite' : 'none',
                  }}>
              {score}
            </span>
            <RiskTrend current={score} previous={prev} />
          </span>
        )
      },
    },
    {
      accessorKey: 'bssid',
      header: 'Device',
      size: 160,
      cell: ({ row }) => {
        const d = row.original
        const vendor = d.vendor && d.vendor !== 'Unknown' ? d.vendor : null
        const dc = inferDeviceClass(d)
        const hasXProto = xProtoMacs.has(d.bssid?.toUpperCase())
        const dcColor = deviceClassColor(dc)
        return (
          <div className="flex items-start gap-1">
            <span className="mt-0.5 shrink-0" title={d.device_class_label || dc}>
              <DeviceClassIcon cls={dc} color={dcColor} />
            </span>
            <div className="flex flex-col leading-tight min-w-0">
              <div className="flex items-center gap-1">
                {vendor && (
                  <span className="text-[10px] truncate" style={{ color: 'var(--aegis-text)' }}>{vendor}</span>
                )}
                {d.oui_tag && (
                  <span className="px-0.5 rounded text-[7px] font-bold shrink-0"
                        title={`OUI tagged: ${d.oui_tag}`}
                        style={{
                          background: d.oui_tag === 'banned' ? 'var(--aegis-danger)' :
                                     d.oui_tag === 'suspicious' ? 'var(--aegis-warning)' : 'var(--aegis-success)',
                          color: 'var(--aegis-on-color)', lineHeight: '12px',
                        }}>{d.oui_tag === 'banned' ? 'B' : d.oui_tag === 'suspicious' ? 'S' : 'T'}</span>
                )}
                {hasXProto && (
                  <span className="px-0.5 rounded text-[7px] font-bold shrink-0"
                        title="Cross-protocol link (WiFi ↔ BLE)"
                        style={{ background: 'var(--aegis-purple)', color: 'var(--aegis-on-color)', lineHeight: '12px' }}>X</span>
                )}
              </div>
              <span className="font-mono text-[10px] cursor-pointer hover:underline whitespace-nowrap"
                    onClick={(e) => handleCopyMac(e, d.bssid)}
                    title="Click to copy"
                    style={{ color: 'var(--aegis-muted)' }}>
                {d.bssid}
              </span>
            </div>
          </div>
        )
      },
    },
    {
      id: 'device_class',
      accessorFn: (row) => inferDeviceClass(row),
      header: 'Type',
      size: 65,
      cell: DeviceClassCell,
    },
    {
      accessorKey: 'ssid',
      header: 'Name/SSID',
      size: 180,
      cell: ({ row }) => {
        const d = row.original
        const isHidden = !d.ssid || d.ssid === '<hidden>'
        return (
          <div className="flex items-center gap-1 truncate">
            {isHidden ? (
              <span className="px-1 py-0 rounded text-[9px] font-medium"
                    style={{ background: 'var(--aegis-bg)', border: '1px dashed var(--aegis-border)', color: 'var(--aegis-muted)' }}>
                HIDDEN
              </span>
            ) : (
              <span className="truncate">{d.ssid}</span>
            )}
            {d.he_capable && (
              <span className="px-1 rounded text-[8px] font-bold shrink-0"
                    style={{ background: 'var(--aegis-cyan)', color: 'var(--aegis-on-color)' }}>6</span>
            )}
            {d.authorized && (
              <span className="px-0.5 rounded text-[8px] font-bold shrink-0 flex items-center"
                    style={{ background: 'var(--aegis-success)', color: 'var(--aegis-on-color)' }}
                    title="Authorized">
                <IconCheck size={12} />
              </span>
            )}
            {d.isMuted && (
              <span className="px-0.5 rounded text-[8px] shrink-0"
                    style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}
                    title="SSID Muted">M</span>
            )}
          </div>
        )
      },
    },
    {
      accessorKey: 'signal_dbm',
      header: () => (
        <span className="cursor-pointer select-none flex items-center gap-1"
              role="button"
              tabIndex={0}
              onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleSignalDisplay() } }}
              onClick={(e) => { e.stopPropagation(); toggleSignalDisplay() }}
              title={`Click to switch to ${signalDisplay === 'bars' ? 'dBm' : 'bars'} view`}>
          Signal {signalDisplay === 'bars' ? <IconSignal size={12} /> : 'dBm'}
        </span>
      ),
      size: 55,
      enableSorting: true,
      cell: ({ getValue }) => {
        const dbm = getValue()
        if (signalDisplay === 'dbm') {
          return (
            <div className="flex items-center gap-1">
              <SignalBars dbm={dbm} />
              <span className="text-[10px] font-mono" style={{ color: 'var(--aegis-muted)' }}>{dbm}</span>
            </div>
          )
        }
        return <SignalBars dbm={dbm} />
      },
    },
    {
      accessorKey: 'channel',
      header: 'Ch',
      size: 40,
      cell: ({ getValue }) => (
        <span className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
          {getValue() ?? '-'}
        </span>
      ),
    },
    {
      accessorKey: 'age_sec',
      header: 'Age',
      size: 50,
      cell: ({ getValue }) => (
        <span className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
          {formatAge(getValue())}
        </span>
      ),
    },
    {
      accessorKey: 'anomaly_type',
      header: 'Status',
      size: 100,
      cell: ({ row }) => {
        const v = row.original.anomaly_type
        const sev = row.original.severity
        const isStable = !v || v === 'STABLE'
        if (isStable) {
          return (
            <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
              STABLE
            </span>
          )
        }
        const sevColor = severityColor(sev)
        return (
          <span className="px-1.5 py-0.5 rounded text-[9px] font-bold truncate"
                style={{ background: sevColor, color: 'var(--aegis-on-color)', maxWidth: '90px', display: 'inline-block' }}
                title={`${v} (${sev || 'N/A'})`}>
            {v}
          </span>
        )
      },
    },
  ]

  if (showCountryColumn) {
    // Insert after the 'device_class' (Type) column
    const typeIdx = cols.findIndex(c => c.id === 'device_class')
    cols.splice(typeIdx + 1, 0, {
      id: 'country',
      accessorKey: 'country_code',
      header: 'Origin',
      size: 42,
      cell: ({ row }) => {
        const d = row.original
        return <CountryFlag code={d.country_code} name={d.country_name} />
      },
    })
  }

  return cols
}
