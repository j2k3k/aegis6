import { useMemo, useCallback, useState, useRef, useEffect } from 'react'
import {
  useReactTable,
  getCoreRowModel,
  getSortedRowModel,
  flexRender,
} from '@tanstack/react-table'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { useSystemStore } from '../../stores/systemStore'
import { ContextMenu } from '../ContextMenu'
import { riskColor, formatTimestamp, inferDeviceClass, DeviceClassCell, SignalBars } from './DeviceTableUtils'
import { getContextMenuItems } from './DeviceTableContextMenu'
import { useDeviceRowClick, muteOui, copyMac, setDeviceName } from '../../hooks/useDeviceActions'
import { IconCheck } from '../Icons'
import { CountryFlag } from './CountryFlag'

export function DeviceHistoryTable({ paused }) {
  const getHistoryDevices = useDeviceStore(s => s.getHistoryDevices)
  const deviceHistory = useDeviceStore(s => s.deviceHistory)
  const riskScores = useDeviceStore(s => s.riskScores)
  const historySearchQuery = useDeviceStore(s => s.historySearchQuery)
  const authorizedBssids = useDeviceStore(s => s.authorizedBssids)
  const mutedSsids = useDeviceStore(s => s.mutedSsids)
  const selectedBssid = useDeviceStore(s => s.selectedBssid)
  const selectDevice = useDeviceStore(s => s.selectDevice)
  const toggleAuthorize = useDeviceStore(s => s.toggleAuthorize)
  const toggleMuteSsid = useDeviceStore(s => s.toggleMuteSsid)
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)

  // Selection (shared store with Live view)
  const selectedBssids = useDeviceStore(s => s.selectedBssids)
  const toggleSelectBssid = useDeviceStore(s => s.toggleSelectBssid)
  const selectBssids = useDeviceStore(s => s.selectBssids)
  const clearSelection = useDeviceStore(s => s.clearSelection)
  const bulkAuthorize = useDeviceStore(s => s.bulkAuthorize)

  const showCountryColumn = useSystemStore(s => s.showCountryColumn)

  const [ctxMenu, setCtxMenu] = useState(null)
  const [nameModal, setNameModal] = useState(null)

  const activeHistoryFilters = useDeviceStore(s => s.activeHistoryFilters)

  const liveData = useMemo(
    () => getHistoryDevices(),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [getHistoryDevices, deviceHistory, riskScores, historySearchQuery, authorizedBssids, mutedSsids, activeHistoryFilters]
  )

  // Freeze data when paused
  const frozenRef = useRef(null)
  useEffect(() => {
    if (paused && !frozenRef.current) {
      frozenRef.current = liveData
    } else if (!paused) {
      frozenRef.current = null
    }
  }, [paused, liveData])
  const data = paused && frozenRef.current ? frozenRef.current : liveData

  const handleRowClick = useDeviceRowClick()

  const handleContextMenu = useCallback((e, device) => {
    e.preventDefault()
    e.stopPropagation()
    setCtxMenu({ x: e.clientX, y: e.clientY, device })
  }, [])

  const handleMuteOui = useCallback((bssid) => muteOui(bssid), [])

  const handleSetName = useCallback((device) => {
    setNameModal({ bssid: device.bssid, currentName: device.ssid || '' })
  }, [])

  const getContextMenuItemsWrapper = useCallback((device) => {
    return getContextMenuItems({
      device,
      selectDevice,
      setSelectedMacFilter,
      onSetName: handleSetName,
      toggleAuthorize,
      toggleMuteSsid,
      handleMuteOui,
    })
  }, [selectDevice, setSelectedMacFilter, handleSetName, toggleAuthorize, toggleMuteSsid, handleMuteOui])

  const handleCopyMac = useCallback((e, mac) => copyMac(mac, e), [])

  const visibleBssids = useMemo(() => data.map(d => d.bssid), [data])
  const selectAllVisible = useCallback(() => selectBssids(visibleBssids), [selectBssids, visibleBssids])

  const columns = useMemo(() => [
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
      size: 50,
      cell: ({ getValue }) => {
        const score = getValue() ?? 0
        if (score === 0) {
          return <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>—</span>
        }
        return (
          <span className="inline-block px-1.5 py-0.5 rounded text-[10px] font-bold text-center"
                style={{ background: riskColor(score), color: 'var(--aegis-on-color)', minWidth: '28px' }}>
            {score}
          </span>
        )
      },
    },
    {
      accessorKey: 'bssid',
      header: 'MAC',
      size: 140,
      cell: ({ getValue }) => (
        <span className="font-mono text-[11px] cursor-pointer hover:underline whitespace-nowrap"
              onClick={(e) => handleCopyMac(e, getValue())}
              title="Click to copy">
          {getValue()}
        </span>
      ),
    },
    {
      accessorKey: 'ssid',
      header: 'Name/SSID',
      size: 160,
      cell: ({ row }) => {
        const d = row.original
        const name = d.custom_name || d.ssid
        const isHidden = !name || name === '<hidden>'
        return (
          <div className="flex items-center gap-1 truncate">
            <span className="truncate"
                  style={isHidden ? { color: 'var(--aegis-muted)', fontStyle: 'italic' } : {}}>
              {isHidden ? '<hidden>' : name}
            </span>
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
      accessorKey: 'vendor',
      header: 'Vendor',
      size: 100,
      cell: ({ getValue }) => (
        <span className="text-[11px] truncate block" style={{ color: 'var(--aegis-muted)' }}>
          {getValue() || '-'}
        </span>
      ),
    },
    {
      id: 'device_class',
      accessorFn: (row) => inferDeviceClass(row),
      header: 'Type',
      size: 60,
      cell: DeviceClassCell,
    },
    ...(showCountryColumn ? [{
      id: 'country',
      accessorKey: 'country_code',
      header: 'Origin',
      size: 42,
      cell: ({ row }) => {
        const d = row.original
        return <CountryFlag code={d.country_code} name={d.country_name} />
      },
    }] : []),
    {
      id: 'status_badges',
      header: 'Status',
      size: 70,
      cell: ({ row }) => {
        const d = row.original
        return (
          <div className="flex items-center gap-1">
            {d.authorized && (
              <span className="px-1 py-0.5 rounded text-[9px] font-bold"
                    style={{ background: 'var(--aegis-success)', color: 'var(--aegis-on-color)' }}>AUTH</span>
            )}
            {d.isMuted && (
              <span className="px-1 py-0.5 rounded text-[9px] font-bold"
                    style={{ background: 'var(--aegis-muted)', color: 'var(--aegis-on-color)' }}>MUTED</span>
            )}
            {d.type === 'ble' && (
              <span className="px-1 py-0.5 rounded text-[9px] font-bold"
                    style={{ background: 'var(--aegis-info)', color: 'var(--aegis-on-color)' }}>BLE</span>
            )}
            {!d.authorized && !d.isMuted && d.type !== 'ble' && (
              <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>-</span>
            )}
          </div>
        )
      },
    },
    {
      accessorKey: 'first_seen',
      header: 'First',
      size: 65,
      cell: ({ getValue }) => {
        const v = getValue()
        return (
          <span className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}
                title={v ? new Date(v * 1000).toLocaleString() : ''}>
            {formatTimestamp(v)}
          </span>
        )
      },
    },
    {
      accessorKey: 'last_seen',
      header: 'Last',
      size: 65,
      cell: ({ getValue }) => {
        const v = getValue()
        return (
          <span className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}
                title={v ? new Date(v * 1000).toLocaleString() : ''}>
            {formatTimestamp(v)}
          </span>
        )
      },
    },
    {
      accessorKey: 'signal_dbm',
      header: 'Signal',
      size: 55,
      cell: ({ getValue }) => {
        const v = getValue()
        if (v == null) return <span className="text-[10px]" style={{ color: 'var(--aegis-muted)' }}>-</span>
        return (
          <div className="flex items-center gap-1">
            <SignalBars dbm={v} />
            <span className="text-[10px] font-mono" style={{ color: 'var(--aegis-muted)' }}>{v}</span>
          </div>
        )
      },
    },
  ], [handleCopyMac, selectedBssids, toggleSelectBssid, selectAllVisible, clearSelection, visibleBssids, showCountryColumn])

  const table = useReactTable({
    data,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    initialState: {
      sorting: [{ id: 'last_seen', desc: true }],
    },
  })

  return (
    <div className="flex flex-col" style={{ maxHeight: '100%' }}>
      {/* Bulk action bar */}
      {selectedBssids.size > 0 && (
        <div className="flex items-center gap-2 px-3 py-1.5 shrink-0"
             style={{ background: 'var(--aegis-accent-bg)', borderBottom: '1px solid var(--aegis-border)' }}>
          <span className="text-[11px] font-medium" style={{ color: 'var(--aegis-on-color)' }}>
            {selectedBssids.size} selected
          </span>
          <button className="text-[10px] px-2 py-0.5 rounded"
                  style={{ background: 'var(--aegis-success)', color: '#000', cursor: 'pointer', fontWeight: 600 }}
                  onClick={() => bulkAuthorize(true)}>
            Authorize All
          </button>
          <button className="text-[10px] px-2 py-0.5 rounded"
                  style={{ background: 'var(--aegis-warning)', color: '#000', cursor: 'pointer', fontWeight: 600 }}
                  onClick={() => bulkAuthorize(false)}>
            Deauthorize All
          </button>
          <button className="text-[10px] px-1.5 py-0.5 rounded"
                  style={{ background: 'transparent', color: 'var(--aegis-on-color)', cursor: 'pointer', border: '1px solid var(--aegis-border)' }}
                  onClick={clearSelection}>
            Clear
          </button>
        </div>
      )}

      {/* Pause indicator */}
      {paused && (
        <div className="flex items-center justify-center py-1 shrink-0"
             style={{ background: 'var(--aegis-warning)', color: '#000' }}>
          <span className="text-[10px] font-bold">PAUSED — history frozen</span>
        </div>
      )}

      <div className="text-xs overflow-x-auto flex-1" style={{ maxHeight: '100%' }}>
        <table role="grid" style={{ tableLayout: 'fixed', width: '100%' }}>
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
                        style={{ color: 'var(--aegis-muted)', width: header.getSize(), whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}
                        onClick={header.column.getToggleSortingHandler()}
                        aria-sort={ariaSortValue}>
                      {flexRender(header.column.columnDef.header, header.getContext())}
                      {sortState === 'asc' ? ' ▴' : sortState === 'desc' ? ' ▾' : ''}
                    </th>
                  )
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {table.getRowModel().rows.map(row => (
              <tr key={row.id}
                  className="cursor-pointer"
                  onClick={() => handleRowClick(row.original.bssid)}
                  onContextMenu={(e) => handleContextMenu(e, row.original)}
                  aria-selected={row.original.bssid === selectedBssid}
                  style={{
                    background: row.original.bssid === selectedBssid ? 'var(--aegis-bg3)' : 'transparent',
                    borderBottom: '1px solid var(--aegis-border)',
                  }}
                  onMouseEnter={e => e.currentTarget.style.background = 'var(--aegis-bg3)'}
                  onMouseLeave={e => e.currentTarget.style.background = row.original.bssid === selectedBssid ? 'var(--aegis-bg3)' : 'transparent'}>
                {row.getVisibleCells().map(cell => (
                  <td key={cell.id} className="px-2 py-1.5 overflow-hidden text-ellipsis whitespace-nowrap"
                      style={{ width: cell.column.getSize() }}>
                    {flexRender(cell.column.columnDef.cell, cell.getContext())}
                  </td>
                ))}
              </tr>
            ))}
            {data.length === 0 && (
              <tr>
                <td colSpan={columns.length} className="px-4 py-8 text-center"
                    style={{ color: 'var(--aegis-muted)' }}>
                  No devices in history yet — waiting for data...
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {ctxMenu && (
        <ContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          onClose={() => setCtxMenu(null)}
          items={getContextMenuItemsWrapper(ctxMenu.device)}
        />
      )}

      {/* Rename modal */}
      {nameModal && (
        <div className="fixed inset-0 flex items-center justify-center z-[100]"
             style={{ background: 'rgba(0,0,0,0.5)' }}
             onClick={() => setNameModal(null)}>
          <div className="rounded-lg p-4 w-72"
               style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}
               onClick={e => e.stopPropagation()}>
            <div className="text-xs font-bold mb-2" style={{ color: 'var(--aegis-text)' }}>Set Device Name</div>
            <input
              autoFocus
              className="w-full px-2 py-1 rounded border text-[11px] outline-none mb-2"
              style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }}
              defaultValue={nameModal.currentName}
              onKeyDown={async (e) => {
                if (e.key === 'Enter') {
                  await setDeviceName(nameModal.bssid, e.target.value)
                  setNameModal(null)
                } else if (e.key === 'Escape') {
                  setNameModal(null)
                }
              }}
            />
            <div className="text-[9px]" style={{ color: 'var(--aegis-muted)' }}>Press Enter to save, Escape to cancel</div>
          </div>
        </div>
      )}
    </div>
  )
}
