import { useMemo, useCallback, useState, useRef } from 'react'
import {
  useReactTable,
  getCoreRowModel,
  getSortedRowModel,
  flexRender,
} from '@tanstack/react-table'
import { useVirtualizer } from '@tanstack/react-virtual'
import { IconCheck, IconDash } from '../Icons'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { useSystemStore } from '../../stores/systemStore'
import { ContextMenu } from '../ContextMenu'
import { ROW_HEIGHT } from './DeviceTableUtils'
import { buildColumns } from './DeviceTableColumns'
import { getContextMenuItems } from './DeviceTableContextMenu'
import { useDeviceRowClick, muteOui, copyMac } from '../../hooks/useDeviceActions'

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
  const crossProtocol = useEventStore(s => s.crossProtocol)
  const connected = useSystemStore(s => s.connected)
  const status = useSystemStore(s => s.status)
  const signalDisplay = useSystemStore(s => s.signalDisplay)
  const toggleSignalDisplay = useSystemStore(s => s.toggleSignalDisplay)

  // Build a set of MACs that have cross-protocol links for badge display
  const xProtoMacs = useMemo(() => {
    const macs = new Set()
    if (crossProtocol?.links) {
      crossProtocol.links.forEach(l => {
        if (l.wifi_mac) macs.add(l.wifi_mac.toUpperCase())
        if (l.ble_mac) macs.add(l.ble_mac.toUpperCase())
      })
    }
    return macs
  }, [crossProtocol])

  const [ctxMenu, setCtxMenu] = useState(null) // { x, y, device }
  const [focusedIdx, setFocusedIdx] = useState(-1)   // keyboard focus
  const [hoveredIdx, setHoveredIdx] = useState(-1)    // mouse hover (separate from keyboard)

  const data = useMemo(
    () => getUnifiedDevices(),
    [getUnifiedDevices, wifiDevices, bleDevices, riskScores, searchQuery, activeFilters, authorizedBssids, mutedSsids]
  )

  const handleRowClick = useDeviceRowClick()

  const handleContextMenu = useCallback((e, device) => {
    e.preventDefault()
    e.stopPropagation()
    setCtxMenu({ x: e.clientX, y: e.clientY, device })
  }, [])

  const handleCopyMac = useCallback((e, mac) => copyMac(mac, e), [])

  const handleMuteOui = useCallback((bssid) => muteOui(bssid), [])

  const getContextMenuItemsWrapper = useCallback((device) => {
    return getContextMenuItems({
      device,
      selectDevice,
      setSelectedMacFilter,
      toggleAuthorize,
      toggleMuteSsid,
      handleMuteOui,
    })
  }, [selectDevice, setSelectedMacFilter, toggleAuthorize, toggleMuteSsid, handleMuteOui])

  const columns = useMemo(
    () => buildColumns({ handleCopyMac, signalDisplay, toggleSignalDisplay, xProtoMacs }),
    [handleCopyMac, signalDisplay, toggleSignalDisplay, xProtoMacs]
  )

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
        <colgroup>
          {table.getAllColumns().map(col => (
            <col key={col.id} style={{ width: col.getSize() }} />
          ))}
        </colgroup>
        <thead className="sticky top-0" style={{ background: 'var(--aegis-bg3)', zIndex: 1 }}>
          {table.getHeaderGroups().map(hg => (
            <tr key={hg.id}>
              {hg.headers.map(header => {
                const sortState = header.column.getIsSorted()
                const ariaSortValue = sortState === 'asc' ? 'ascending' : sortState === 'desc' ? 'descending' : 'none'
                return (
                  <th key={header.id}
                      className="px-2 py-1.5 text-left font-medium cursor-pointer select-none"
                      style={{ color: 'var(--aegis-muted)' }}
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
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length} className="px-4 py-10 text-center">
                <EmptyState connected={connected} status={status} />
              </td>
            </tr>
          ) : (
            <>
              {virtualizer.getVirtualItems()[0]?.start > 0 && (
                <tr><td colSpan={columns.length} style={{ height: virtualizer.getVirtualItems()[0].start, padding: 0, border: 'none' }} /></tr>
              )}
              {virtualizer.getVirtualItems().map((virtualRow) => {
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
                        height: `${virtualRow.size}px`,
                        background: isSelected || isFocused || isHovered ? 'var(--aegis-bg3)' : 'transparent',
                        borderBottom: '1px solid var(--aegis-border)',
                      }}
                      onMouseEnter={() => setHoveredIdx(rowIdx)}
                      onMouseLeave={() => setHoveredIdx(-1)}>
                    {row.getVisibleCells().map(cell => (
                      <td key={cell.id} className="px-2 py-1.5">
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    ))}
                  </tr>
                )
              })}
              {(() => {
                const items = virtualizer.getVirtualItems()
                const lastItem = items[items.length - 1]
                const bottomPad = lastItem ? virtualizer.getTotalSize() - lastItem.end : 0
                return bottomPad > 0 ? <tr><td colSpan={columns.length} style={{ height: bottomPad, padding: 0, border: 'none' }} /></tr> : null
              })()}
            </>
          )}
        </tbody>
      </table>

      {/* Context Menu */}
      {ctxMenu && (
        <ContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          onClose={() => setCtxMenu(null)}
          items={getContextMenuItemsWrapper(ctxMenu.device)}
        />
      )}
    </div>
  )
}

/** Three-phase empty state: connecting → listening → error */
function EmptyState({ connected, status }) {
  const monitorActive = status?.monitor_mode ?? false
  const bleActive = status?.ble_active ?? false
  const gpsFix = status?.gps?.fix ?? false
  const currentChannel = status?.channel ?? null

  if (!connected) {
    return (
      <div className="flex flex-col items-center gap-3">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-warning)"
             strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ animation: 'pulse 1.5s infinite' }}>
          <path d="M12 2v4m0 12v4M4.93 4.93l2.83 2.83m8.48 8.48l2.83 2.83M2 12h4m12 0h4M4.93 19.07l2.83-2.83m8.48-8.48l2.83-2.83"/>
        </svg>
        <div className="text-xs font-medium" style={{ color: 'var(--aegis-warning)' }}>
          Connecting to Aegis-6...
        </div>
        <div className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
          Establishing event stream
        </div>
      </div>
    )
  }

  if (!monitorActive) {
    return (
      <div className="flex flex-col items-center gap-3">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-danger)"
             strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
        </svg>
        <div className="text-xs font-medium" style={{ color: 'var(--aegis-danger)' }}>
          Monitor mode not active
        </div>
        <div className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
          Check wireless adapter and run setup wizard
        </div>
      </div>
    )
  }

  const isPcap = status?.ingest_mode === 'pcap'

  return (
    <div className="flex flex-col items-center gap-3">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="var(--aegis-accent-text)"
           strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ animation: 'pulse 2s infinite' }}>
        <path d="M4.9 16.1C1 12.2 1 5.8 4.9 1.9"/>
        <path d="M7.8 4.7a6.14 6.14 0 0 0-.8 7.5"/>
        <circle cx="12" cy="9" r="2"/>
        <path d="M16.2 4.7a6.14 6.14 0 0 1 .8 7.5"/>
        <path d="M19.1 1.9a10.14 10.14 0 0 1 0 14.2"/>
      </svg>
      <div className="text-xs font-medium" style={{ color: 'var(--aegis-accent-text)' }}>
        {isPcap ? 'PCAP Replay Mode' : `Listening${currentChannel ? ` on channel ${currentChannel}` : ''}...`}
      </div>
      {!isPcap && (
        <div className="flex items-center gap-3 mt-1">
          <StatusCheck active={monitorActive} label="MON" />
          <StatusCheck active={bleActive} label="BLE" />
          <StatusCheck active={gpsFix} label="GPS" />
          <StatusCheck active={connected} label="SSE" />
        </div>
      )}
      <div className="text-[11px] mt-1" style={{ color: 'var(--aegis-muted)' }}>
        {isPcap ? 'Devices will appear as packets are replayed' : 'Devices will appear as beacons are captured'}
      </div>
    </div>
  )
}

function StatusCheck({ active, label }) {
  return (
    <span className="flex items-center gap-1 text-[11px]"
          style={{ color: active ? 'var(--aegis-success)' : 'var(--aegis-muted)' }}>
      <span className="flex items-center">
        {active ? <IconCheck size={12} /> : <IconDash size={12} />}
      </span>
      <span style={{ fontWeight: active ? 600 : 400 }}>{label}</span>
    </span>
  )
}
