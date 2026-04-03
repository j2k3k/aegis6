import { useMemo, useCallback, useState } from 'react'
import {
  useReactTable,
  getCoreRowModel,
  getSortedRowModel,
  flexRender,
} from '@tanstack/react-table'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'
import { ContextMenu } from '../ContextMenu'
import { riskColor, formatTimestamp } from './DeviceTableUtils'
import { getContextMenuItems } from './DeviceTableContextMenu'
import { useDeviceRowClick, muteOui, copyMac } from '../../hooks/useDeviceActions'

export function DeviceHistoryTable() {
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

  const [ctxMenu, setCtxMenu] = useState(null)

  const data = useMemo(
    () => getHistoryDevices(),
    [getHistoryDevices, deviceHistory, riskScores, historySearchQuery, authorizedBssids, mutedSsids]
  )

  const handleRowClick = useDeviceRowClick()

  const handleContextMenu = useCallback((e, device) => {
    e.preventDefault()
    e.stopPropagation()
    setCtxMenu({ x: e.clientX, y: e.clientY, device })
  }, [])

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

  const handleCopyMac = useCallback((e, mac) => copyMac(mac, e), [])

  const columns = useMemo(() => [
    {
      accessorKey: 'risk',
      header: 'Risk',
      size: 50,
      cell: ({ getValue }) => {
        const score = getValue() ?? 0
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
        return (
          <span className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
            {v != null ? `${v} dBm` : '-'}
          </span>
        )
      },
    },
  ], [handleCopyMac])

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
    <div className="text-xs overflow-x-auto" style={{ maxHeight: '100%' }}>
      <table role="grid" style={{ tableLayout: 'fixed', width: '100%' }}>
        <thead className="sticky top-0" style={{ background: 'var(--aegis-bg3)' }}>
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
