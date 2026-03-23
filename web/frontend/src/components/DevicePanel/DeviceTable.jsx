import { useMemo, useCallback, useState, useRef } from 'react'
import {
  useReactTable,
  getCoreRowModel,
  getSortedRowModel,
  flexRender,
} from '@tanstack/react-table'
import { useVirtualizer } from '@tanstack/react-virtual'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { ContextMenu } from '../ContextMenu'
import { showToast } from '../ActionToast'

const ROW_HEIGHT = 32 // px per row

function formatAge(sec) {
  if (sec == null) return '-'
  if (sec < 60) return `${Math.round(sec)}s`
  if (sec < 3600) return `${Math.round(sec / 60)}m`
  if (sec < 86400) return `${Math.round(sec / 3600)}h`
  return `${Math.round(sec / 86400)}d`
}

function riskColor(score) {
  if (score >= 90) return 'var(--aegis-risk-critical)'
  if (score >= 70) return 'var(--aegis-risk-high)'
  if (score >= 50) return 'var(--aegis-risk-med-high)'
  if (score >= 30) return 'var(--aegis-risk-med)'
  if (score >= 15) return 'var(--aegis-risk-med-low)'
  return 'var(--aegis-risk-low)'
}

function SignalBars({ dbm }) {
  const strength = dbm > -50 ? 4 : dbm > -60 ? 3 : dbm > -70 ? 2 : dbm > -80 ? 1 : 0
  return (
    <span className="inline-flex items-end gap-px" title={`${dbm} dBm`}>
      {[1, 2, 3, 4].map(i => (
        <span key={i} style={{
          width: '3px',
          height: `${4 + i * 3}px`,
          background: i <= strength ? 'var(--aegis-success)' : 'var(--aegis-border)',
          borderRadius: '1px',
        }} />
      ))}
    </span>
  )
}

export function DeviceTable() {
  const getUnifiedDevices = useDeviceStore(s => s.getUnifiedDevices)
  const wifiDevices = useDeviceStore(s => s.wifiDevices)
  const bleDevices = useDeviceStore(s => s.bleDevices)
  const riskScores = useDeviceStore(s => s.riskScores)
  const searchQuery = useDeviceStore(s => s.searchQuery)
  const activeFilters = useDeviceStore(s => s.activeFilters)
  const authorizedBssids = useDeviceStore(s => s.authorizedBssids)
  const mutedSsids = useDeviceStore(s => s.mutedSsids)
  const selectedBssid = useDeviceStore(s => s.selectedBssid)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const toggleAuthorize = useDeviceStore(s => s.toggleAuthorize)
  const toggleMuteSsid = useDeviceStore(s => s.toggleMuteSsid)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)

  const [ctxMenu, setCtxMenu] = useState(null) // { x, y, device }
  const [focusedIdx, setFocusedIdx] = useState(-1)   // keyboard focus
  const [hoveredIdx, setHoveredIdx] = useState(-1)    // mouse hover (separate from keyboard)

  const data = useMemo(
    () => getUnifiedDevices(),
    [getUnifiedDevices, wifiDevices, bleDevices, riskScores, searchQuery, activeFilters, authorizedBssids, mutedSsids]
  )

  const handleRowClick = useCallback((bssid) => {
    if (selectedBssid === bssid) {
      selectDevice(null)
      setSelectedMacFilter(null)
    } else {
      selectDevice(bssid)
      setSelectedMacFilter(bssid)
    }
  }, [selectedBssid, selectDevice, setSelectedMacFilter])

  const handleContextMenu = useCallback((e, device) => {
    e.preventDefault()
    e.stopPropagation()
    setCtxMenu({ x: e.clientX, y: e.clientY, device })
  }, [])

  const copyMac = useCallback((e, mac) => {
    e.stopPropagation()
    navigator.clipboard?.writeText(mac)
    showToast('MAC copied')
  }, [])

  const handleMuteOui = useCallback(async (bssid) => {
    try {
      const prefix = bssid.replace(/[:-]/g, '').substring(0, 6)
      const res = await fetch('/api/oui/mute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prefix }),
      })
      if (res.ok) showToast('OUI muted')
    } catch (err) {
      showToast('Failed to mute OUI', 'error')
    }
  }, [])

  const getContextMenuItems = useCallback((device) => {
    const isAuth = device.authorized
    const ssid = device.ssid
    const hasSsid = ssid && ssid !== '<hidden>'
    const isMuted = device.isMuted

    return [
      {
        label: 'View Detail',
        icon: '◎',
        onClick: () => { selectDevice(device.bssid); setSelectedMacFilter(device.bssid) },
      },
      {
        label: 'Hunt Mode',
        icon: '⊕',
        onClick: () => {
          const event = new CustomEvent('aegis-hunt-open', { detail: { mac: device.bssid } })
          window.dispatchEvent(event)
        },
      },
      {
        label: 'Filter Events by MAC',
        icon: '⊳',
        onClick: () => setSelectedMacFilter(device.bssid),
      },
      { divider: true },
      {
        label: isAuth ? 'Unauthorize' : 'Authorize',
        icon: isAuth ? '✕' : '✓',
        active: isAuth,
        onClick: () => {
          toggleAuthorize(device.bssid)
          showToast(isAuth ? 'Device unauthorized' : 'Device authorized')
        },
      },
      {
        label: isMuted ? 'Unmute SSID' : 'Mute SSID',
        icon: isMuted ? '♪' : '♩',
        hidden: !hasSsid,
        onClick: () => {
          toggleMuteSsid(ssid)
          showToast(isMuted ? `Unmuted ${ssid}` : `Muted ${ssid}`)
        },
      },
      {
        label: 'Mute OUI',
        icon: 'Ø',
        onClick: () => handleMuteOui(device.bssid),
      },
      {
        label: 'Set Name',
        icon: '✎',
        onClick: () => {
          const name = window.prompt('Enter display name for device:', device.ssid || '')
          if (name !== null) {
            fetch('/api/devices/name', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ bssid: device.bssid, name: name.trim() }),
            }).then(r => { if (r.ok) showToast('Device named') }).catch(() => showToast('Failed', 'error'))
          }
        },
      },
      { divider: true },
      {
        label: 'Copy MAC',
        icon: '⎘',
        shortcut: 'Click MAC',
        onClick: () => {
          navigator.clipboard?.writeText(device.bssid)
          showToast('MAC copied')
        },
      },
    ]
  }, [selectDevice, setSelectedMacFilter, toggleAuthorize, toggleMuteSsid, handleMuteOui])

  const columns = useMemo(() => [
    {
      accessorKey: 'risk',
      header: 'Risk',
      size: 50,
      cell: ({ getValue }) => {
        const score = getValue()
        return (
          <span className="inline-block px-1.5 py-0.5 rounded text-[10px] font-bold text-center"
                style={{
                  background: riskColor(score),
                  color: '#fff',
                  minWidth: '28px',
                  animation: score >= 80 ? 'pulse 1.5s infinite' : 'none',
                }}>
            {score}
          </span>
        )
      },
    },
    {
      accessorKey: 'bssid',
      header: 'MAC',
      size: 160,
      cell: ({ getValue }) => (
        <span className="font-mono text-[11px] cursor-pointer hover:underline whitespace-nowrap"
              onClick={(e) => copyMac(e, getValue())}
              title="Click to copy">
          {getValue()}
        </span>
      ),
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
            <span className="truncate"
                  style={isHidden ? { color: 'var(--aegis-muted)', fontStyle: 'italic' } : {}}>
              {isHidden ? '<hidden>' : d.ssid}
            </span>
            {d.he_capable && (
              <span className="px-1 rounded text-[8px] font-bold shrink-0"
                    style={{ background: 'var(--aegis-cyan)', color: '#fff' }}>6</span>
            )}
            {d.authorized && (
              <span className="px-0.5 rounded text-[8px] font-bold shrink-0"
                    style={{ background: 'var(--aegis-success)', color: '#fff' }}
                    title="Authorized">✓</span>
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
      header: 'Signal',
      size: 50,
      cell: ({ getValue }) => (
        <div className="flex items-center gap-1">
          <SignalBars dbm={getValue()} />
          <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>{getValue()}</span>
        </div>
      ),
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
      size: 80,
      cell: ({ getValue }) => {
        const v = getValue()
        const isStable = !v || v === 'STABLE'
        return (
          <span className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                style={isStable
                  ? { color: 'var(--aegis-muted)' }
                  : { background: 'var(--aegis-danger)', color: '#fff' }
                }>
            {isStable ? 'STABLE' : v}
          </span>
        )
      },
    },
  ], [copyMac])

  const table = useReactTable({
    data,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    initialState: {
      sorting: [{ id: 'risk', desc: true }],
    },
  })

  const handleKeyDown = useCallback((e) => {
    const rows = table.getRowModel().rows
    if (!rows.length) return
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setFocusedIdx(prev => Math.min(prev + 1, rows.length - 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setFocusedIdx(prev => Math.max(prev - 1, 0))
    } else if (e.key === 'Enter' && focusedIdx >= 0 && focusedIdx < rows.length) {
      e.preventDefault()
      handleRowClick(rows[focusedIdx].original.bssid)
    } else if (e.key === 'Escape') {
      setFocusedIdx(-1)
    }
  }, [focusedIdx, table, handleRowClick])

  const tableContainerRef = useRef(null)
  const rows = table.getRowModel().rows

  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => tableContainerRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 15,
  })

  return (
    <div ref={tableContainerRef}
         className="text-xs overflow-auto"
         tabIndex={0} onKeyDown={handleKeyDown}
         style={{ outline: 'none', maxHeight: '100%' }}>
      <table className="w-full" role="grid" style={{ tableLayout: 'fixed' }}>
        <thead className="sticky top-0" style={{ background: 'var(--aegis-bg3)', zIndex: 1 }}>
          {table.getHeaderGroups().map(hg => (
            <tr key={hg.id}>
              {hg.headers.map(header => {
                const sortState = header.column.getIsSorted()
                const ariaSortValue = sortState === 'asc' ? 'ascending' : sortState === 'desc' ? 'descending' : 'none'
                return (
                  <th key={header.id}
                      className="px-2 py-1.5 text-left font-medium cursor-pointer select-none"
                      style={{ color: 'var(--aegis-muted)', width: header.getSize() }}
                      onClick={header.column.getToggleSortingHandler()}
                      aria-sort={ariaSortValue}>
                    {flexRender(header.column.columnDef.header, header.getContext())}
                    {sortState === 'asc' ? ' ▴' :
                     sortState === 'desc' ? ' ▾' : ''}
                  </th>
                )
              })}
            </tr>
          ))}
        </thead>
        <tbody style={{ height: `${virtualizer.getTotalSize()}px`, position: 'relative' }}>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length} className="px-4 py-12 text-center">
                <div className="flex flex-col items-center gap-2">
                  <div className="text-2xl" style={{ opacity: 0.2 }}>◇</div>
                  <div className="text-xs font-medium" style={{ color: 'var(--aegis-muted)' }}>
                    No devices detected
                  </div>
                  <div className="text-[10px]" style={{ color: 'var(--aegis-border)' }}>
                    Waiting for WiFi and BLE data...
                  </div>
                  <div className="w-full mt-3 space-y-2 px-4">
                    {[1, 2, 3].map(i => (
                      <div key={i} className="flex gap-3 items-center" style={{ opacity: 0.4 - i * 0.1 }}>
                        <div className="skeleton" style={{ width: 32, height: 16 }} />
                        <div className="skeleton" style={{ width: 120, height: 12 }} />
                        <div className="skeleton flex-1" style={{ height: 12 }} />
                        <div className="skeleton" style={{ width: 40, height: 12 }} />
                      </div>
                    ))}
                  </div>
                </div>
              </td>
            </tr>
          ) : (
            virtualizer.getVirtualItems().map((virtualRow) => {
              const row = rows[virtualRow.index]
              const rowIdx = virtualRow.index
              const isSelected = row.original.bssid === selectedBssid
              const isFocused = rowIdx === focusedIdx
              const isHovered = rowIdx === hoveredIdx
              return (
                <tr key={row.id}
                    className={`cursor-pointer${isFocused ? ' device-row-active' : ''}`}
                    onClick={() => handleRowClick(row.original.bssid)}
                    onContextMenu={(e) => handleContextMenu(e, row.original)}
                    aria-selected={isSelected}
                    style={{
                      position: 'absolute',
                      top: 0,
                      left: 0,
                      width: '100%',
                      height: `${virtualRow.size}px`,
                      transform: `translateY(${virtualRow.start}px)`,
                      display: 'table-row',
                      background: isSelected || isFocused || isHovered ? 'var(--aegis-bg3)' : 'transparent',
                      borderBottom: '1px solid var(--aegis-border)',
                    }}
                    onMouseEnter={() => setHoveredIdx(rowIdx)}
                    onMouseLeave={() => setHoveredIdx(-1)}>
                  {row.getVisibleCells().map(cell => (
                    <td key={cell.id} className="px-2 py-1.5" style={{ width: cell.column.getSize() }}>
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              )
            })
          )}
        </tbody>
      </table>

      {/* Context Menu */}
      {ctxMenu && (
        <ContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          onClose={() => setCtxMenu(null)}
          items={getContextMenuItems(ctxMenu.device)}
        />
      )}
    </div>
  )
}
