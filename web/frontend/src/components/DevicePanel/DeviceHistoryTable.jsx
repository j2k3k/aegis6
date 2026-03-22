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
import { showToast } from '../ActionToast'

function formatTimestamp(ts) {
  if (!ts) return '-'
  const d = new Date(ts * 1000)
  const now = new Date()
  const diffMs = now - d
  const diffMin = Math.round(diffMs / 60000)
  if (diffMin < 1) return 'just now'
  if (diffMin < 60) return `${diffMin}m ago`
  const diffHr = Math.round(diffMin / 60)
  if (diffHr < 24) return `${diffHr}h ago`
  const diffDay = Math.round(diffHr / 24)
  if (diffDay < 7) return `${diffDay}d ago`
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
}

function riskColor(score) {
  if (score >= 90) return 'var(--aegis-risk-critical)'
  if (score >= 70) return 'var(--aegis-risk-high)'
  if (score >= 50) return 'var(--aegis-risk-med-high)'
  if (score >= 30) return 'var(--aegis-risk-med)'
  if (score >= 15) return 'var(--aegis-risk-med-low)'
  return 'var(--aegis-risk-low)'
}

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

  const handleMuteOui = useCallback(async (bssid) => {
    try {
      const prefix = bssid.replace(/[:-]/g, '').substring(0, 6)
      const res = await fetch('/api/oui/mute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prefix }),
      })
      if (res.ok) showToast('OUI muted')
    } catch { showToast('Failed to mute OUI', 'error') }
  }, [])

  const getContextMenuItems = useCallback((device) => {
    const isAuth = device.authorized
    const ssid = device.ssid
    const hasSsid = ssid && ssid !== '<hidden>'
    const isMuted = device.isMuted
    return [
      { label: 'View Detail', icon: '◎', onClick: () => { selectDevice(device.bssid); setSelectedMacFilter(device.bssid) } },
      { label: 'Filter Events by MAC', icon: '⊳', onClick: () => setSelectedMacFilter(device.bssid) },
      { divider: true },
      { label: isAuth ? 'Unauthorize' : 'Authorize', icon: isAuth ? '✕' : '✓', active: isAuth, onClick: () => { toggleAuthorize(device.bssid); showToast(isAuth ? 'Unauthorized' : 'Authorized') } },
      { label: isMuted ? 'Unmute SSID' : 'Mute SSID', icon: isMuted ? '🔊' : '🔇', hidden: !hasSsid, onClick: () => { toggleMuteSsid(ssid); showToast(isMuted ? `Unmuted ${ssid}` : `Muted ${ssid}`) } },
      { label: 'Mute OUI', icon: 'Ø', onClick: () => handleMuteOui(device.bssid) },
      { divider: true },
      { label: 'Copy MAC', icon: '⎘', onClick: () => { navigator.clipboard?.writeText(device.bssid); showToast('MAC copied') } },
    ]
  }, [selectDevice, setSelectedMacFilter, toggleAuthorize, toggleMuteSsid, handleMuteOui])

  const copyMac = useCallback((e, mac) => {
    e.stopPropagation()
    navigator.clipboard?.writeText(mac)
  }, [])

  const columns = useMemo(() => [
    {
      accessorKey: 'risk',
      header: 'Risk',
      size: 50,
      cell: ({ getValue }) => {
        const score = getValue() ?? 0
        return (
          <span className="inline-block px-1.5 py-0.5 rounded text-[10px] font-bold text-center"
                style={{ background: riskColor(score), color: '#fff', minWidth: '28px' }}>
            {score}
          </span>
        )
      },
    },
    {
      accessorKey: 'bssid',
      header: 'MAC',
      size: 150,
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
                    style={{ background: 'var(--aegis-cyan)', color: '#fff' }}>6</span>
            )}
          </div>
        )
      },
    },
    {
      accessorKey: 'vendor',
      header: 'Vendor',
      size: 120,
      cell: ({ getValue }) => (
        <span className="text-[11px] truncate block" style={{ color: 'var(--aegis-muted)' }}>
          {getValue() || '-'}
        </span>
      ),
    },
    {
      id: 'status_badges',
      header: 'Status',
      size: 100,
      cell: ({ row }) => {
        const d = row.original
        return (
          <div className="flex items-center gap-1">
            {d.authorized && (
              <span className="px-1 py-0.5 rounded text-[9px] font-bold"
                    style={{ background: 'var(--aegis-success)', color: '#fff' }}>AUTH</span>
            )}
            {d.isMuted && (
              <span className="px-1 py-0.5 rounded text-[9px] font-bold"
                    style={{ background: 'var(--aegis-muted)', color: '#fff' }}>MUTED</span>
            )}
            {d.type === 'ble' && (
              <span className="px-1 py-0.5 rounded text-[9px] font-bold"
                    style={{ background: 'var(--aegis-info)', color: '#fff' }}>BLE</span>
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
      header: 'First Seen',
      size: 90,
      cell: ({ getValue }) => (
        <span className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
          {formatTimestamp(getValue())}
        </span>
      ),
    },
    {
      accessorKey: 'last_seen',
      header: 'Last Seen',
      size: 90,
      cell: ({ getValue }) => (
        <span className="text-[11px]" style={{ color: 'var(--aegis-muted)' }}>
          {formatTimestamp(getValue())}
        </span>
      ),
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
  ], [copyMac])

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
    <div className="text-xs">
      <table className="w-full" role="grid">
        <thead className="sticky top-0" style={{ background: 'var(--aegis-bg3)' }}>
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
                <td key={cell.id} className="px-2 py-1.5" style={{ width: cell.column.getSize() }}>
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
          items={getContextMenuItems(ctxMenu.device)}
        />
      )}
    </div>
  )
}
