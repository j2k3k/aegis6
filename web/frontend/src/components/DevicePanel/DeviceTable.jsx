import { useMemo, useCallback } from 'react'
import {
  useReactTable,
  getCoreRowModel,
  getSortedRowModel,
  flexRender,
} from '@tanstack/react-table'
import { useDeviceStore } from '../../stores/deviceStore'
import { useEventStore } from '../../stores/eventStore'

function formatAge(sec) {
  if (sec == null) return '-'
  if (sec < 60) return `${Math.round(sec)}s`
  if (sec < 3600) return `${Math.round(sec / 60)}m`
  if (sec < 86400) return `${Math.round(sec / 3600)}h`
  return `${Math.round(sec / 86400)}d`
}

function riskColor(score) {
  if (score >= 80) return 'var(--aegis-danger)'
  if (score >= 60) return '#f97316'
  if (score >= 40) return 'var(--aegis-warning)'
  if (score >= 20) return '#eab308'
  return 'var(--aegis-success)'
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
  const setSelectedMacFilter = useEventStore(s => s.setSelectedMacFilter)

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
                    {sortState === 'asc' ? ' ▴' :
                     sortState === 'desc' ? ' ▾' : ''}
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
                No devices detected — waiting for data...
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  )
}
