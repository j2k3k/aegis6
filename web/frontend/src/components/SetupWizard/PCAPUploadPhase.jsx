import * as PS from '../panelStyles'
import { IconCheck, IconX } from '../Icons'

export function PCAPUploadPhase({
  pcapFiles,
  pcapFile,
  pcapSelected,
  pcapUploading,
  pcapListLoading,
  pcapReplaySpeed,
  onFileSelect,
  onUpload,
  onDelete,
  onDeleteAll,
  onToggleSelect,
  onSetReplaySpeed,
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ textAlign: 'center', padding: '4px 0' }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>PCAP Files</h2>
        <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5 }}>
          Upload one or more .pcap/.pcapng/.cap files, then select which to replay.
        </p>
      </div>

      {/* Existing files list */}
      {pcapFiles.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0 2px' }}>
            <span style={{ fontSize: 10, fontWeight: 700, color: 'var(--aegis-muted)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              {pcapFiles.length} file{pcapFiles.length !== 1 ? 's' : ''}
              {pcapSelected.size > 0 && ` · ${pcapSelected.size} selected`}
            </span>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <button onClick={() => {
                if (pcapSelected.size === pcapFiles.length) onToggleSelect(new Set())
                else onToggleSelect(new Set(pcapFiles.map(f => f.filename)))
              }} style={{
                background: 'none', border: 'none', fontSize: 10, color: 'var(--aegis-accent)',
                cursor: 'pointer', padding: '2px 6px',
              }}>{pcapSelected.size === pcapFiles.length ? 'Deselect All' : 'Select All'}</button>
              <button onClick={onDeleteAll} style={{
                background: 'none', border: 'none', fontSize: 10, color: 'var(--aegis-danger)',
                cursor: 'pointer', padding: '2px 6px',
              }}>Clear All</button>
            </div>
          </div>
          {pcapFiles.map(f => {
            const isSelected = pcapSelected.has(f.filename)
            const noWifi = f.has_wifi === false
            return (
              <div key={f.filename}
                   role="button"
                   tabIndex={0}
                   onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onToggleSelect(f.filename) } }}
                   onClick={() => onToggleSelect(f.filename)} style={{
                ...PS.card, padding: '8px 12px',
                display: 'flex', alignItems: 'center', gap: 8,
                cursor: 'pointer', transition: 'all 0.15s',
                border: `2px solid ${noWifi ? 'color-mix(in srgb, var(--aegis-warning) 40%, var(--aegis-border))' : isSelected ? 'var(--aegis-accent-bg)' : 'var(--aegis-border)'}`,
                background: isSelected ? 'color-mix(in srgb, var(--aegis-accent-bg) 8%, var(--aegis-bg2))' : 'var(--aegis-bg2)',
              }}>
                {/* Checkbox */}
                <div style={{
                  width: 14, height: 14, borderRadius: 4, flexShrink: 0,
                  border: `2px solid ${isSelected ? 'var(--aegis-accent)' : 'var(--aegis-border)'}`,
                  background: isSelected ? 'var(--aegis-accent)' : 'transparent',
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  fontSize: 10, color: 'var(--aegis-on-color)', fontWeight: 700,
                }}>
                  {isSelected && <IconCheck size={14} style={{ color: 'var(--aegis-on-color)' }} />}
                </div>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span style={{ fontSize: 11, fontWeight: 600, color: 'var(--aegis-text)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {f.filename}
                    </span>
                    {noWifi && (
                      <span style={{
                        fontSize: 9, fontWeight: 700, padding: '1px 5px', borderRadius: 3,
                        background: 'color-mix(in srgb, var(--aegis-warning) 20%, transparent)',
                        color: 'var(--aegis-warning)', whiteSpace: 'nowrap',
                      }}>NO WIFI</span>
                    )}
                    {f.has_wifi && (
                      <span style={{
                        fontSize: 9, fontWeight: 700, padding: '1px 5px', borderRadius: 3,
                        background: 'color-mix(in srgb, var(--aegis-success) 15%, transparent)',
                        color: 'var(--aegis-success)', whiteSpace: 'nowrap',
                      }}>802.11</span>
                    )}
                  </div>
                  <div style={{ fontSize: 10, color: 'var(--aegis-muted)' }}>
                    {f.size_kb >= 1024 ? `${(f.size_kb / 1024).toFixed(1)} MB` : `${f.size_kb} KB`}
                    {f.wifi_frames > 0 && ` · ${f.wifi_frames} WiFi frames sampled`}
                  </div>
                  {noWifi && f.warning && (
                    <div style={{ fontSize: 9, color: 'var(--aegis-warning)', marginTop: 2, lineHeight: 1.3 }}>
                      {f.warning}
                    </div>
                  )}
                </div>
                <button onClick={e => { e.stopPropagation(); onDelete(f.filename) }} style={{
                  background: 'none', border: 'none', cursor: 'pointer', padding: '4px 6px',
                  fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1,
                  display: 'flex', alignItems: 'center',
                }} title="Delete file"><IconX size={14} /></button>
              </div>
            )
          })}
        </div>
      )}

      {/* File picker */}
      <div style={{
        ...PS.card, padding: pcapFiles.length > 0 ? '16px 16px' : '24px 16px', textAlign: 'center',
        border: '2px dashed var(--aegis-border)',
        cursor: 'pointer',
      }}
           onClick={() => document.getElementById('pcap-file-input')?.click()}
      >
        <input
          id="pcap-file-input"
          type="file"
          accept=".pcap,.pcapng,.cap"
          style={{ display: 'none' }}
          onChange={e => { const f = e.target.files?.[0]; if (f) onFileSelect(f) }}
        />
        {!pcapFile ? (
          <>
            <svg width={pcapFiles.length > 0 ? 20 : 32} height={pcapFiles.length > 0 ? 20 : 32} viewBox="0 0 24 24" fill="none" stroke="var(--aegis-muted)"
                 strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ margin: '0 auto 6px' }} aria-hidden="true">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12" />
            </svg>
            <div style={{ fontSize: 11, color: 'var(--aegis-muted)' }}>
              {pcapFiles.length > 0 ? 'Add another capture file' : 'Click to select a capture file'}
            </div>
          </>
        ) : (
          <div style={{ fontSize: 12, color: 'var(--aegis-text)', fontWeight: 600 }}>
            {pcapFile.name} ({(pcapFile.size / 1024 / 1024).toFixed(1)} MB)
          </div>
        )}
      </div>

      {/* Upload button */}
      {pcapFile && (
        <button onClick={onUpload} disabled={pcapUploading} style={{
          ...PS.btnPrimary, width: '100%', padding: '10px 0',
          opacity: pcapUploading ? 0.6 : 1,
        }}>
          {pcapUploading ? 'Uploading...' : 'Upload'}
        </button>
      )}

      {/* Replay speed */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 16px', ...PS.card }}>
        <span style={{ fontSize: 11, color: 'var(--aegis-muted)', whiteSpace: 'nowrap' }}>Replay speed</span>
        <div style={{ display: 'flex', gap: 6, flex: 1 }}>
          {[{ v: 0, label: 'Max' }, { v: 1, label: '1x' }, { v: 2, label: '2x' }, { v: 0.5, label: '0.5x' }].map(opt => (
            <button key={opt.v} onClick={() => onSetReplaySpeed(opt.v)} style={{
              flex: 1, padding: '6px 0', borderRadius: 8, fontSize: 11, fontWeight: 600,
              cursor: 'pointer', transition: 'all 0.15s', border: 'none',
              background: pcapReplaySpeed === opt.v ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
              color: pcapReplaySpeed === opt.v ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
            }}>{opt.label}</button>
          ))}
        </div>
      </div>
    </div>
  )
}
