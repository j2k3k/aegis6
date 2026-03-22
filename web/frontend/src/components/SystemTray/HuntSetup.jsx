const MAC_REGEX = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/

export function HuntSetup({
  targetMac,
  setMac,
  targetChannel,
  setCh,
  targetType,
  setTargetType,
  antennaMode,
  setAntennaMode,
  audioOn,
  setAudioOn,
  errors,
  onStartHunt,
}) {
  const inputBorder = (field) => errors[field] ? '1px solid var(--aegis-danger)' : '1px solid var(--aegis-border)'

  return (
    <div className="p-3 text-xs">
      <div className="text-sm font-semibold mb-1" style={{ color: 'var(--aegis-text)' }}>
        Hunt Mode — RF Device Homing
      </div>
      <div className="text-[10px] mb-3" style={{ color: 'var(--aegis-muted)' }}>
        Lock onto a target and physically locate it using RSSI gradient tracking with audio feedback.
      </div>

      {errors.api && (
        <div className="px-2 py-1 rounded mb-2 text-[10px]" style={{ background: 'var(--aegis-danger)', color: '#fff' }}>{errors.api}</div>
      )}

      <div className="flex gap-2 mb-1">
        <input value={targetMac} onChange={e => setMac(e.target.value)} placeholder="Target MAC (aa:bb:cc:dd:ee:ff)"
               className="flex-1 px-2 py-1.5 rounded text-xs" style={{ background: 'var(--aegis-bg)', border: inputBorder('mac'), color: 'var(--aegis-text)' }} />
        <input value={targetChannel} onChange={e => setCh(e.target.value)} placeholder="Ch"
               className="w-14 px-2 py-1.5 rounded text-xs" style={{ background: 'var(--aegis-bg)', border: inputBorder('channel'), color: 'var(--aegis-text)' }} />
      </div>
      <div className="mb-2" style={{ minHeight: '14px' }}>
        {errors.mac && <span className="text-[10px]" style={{ color: 'var(--aegis-danger)' }}>{errors.mac}</span>}
        {errors.channel && <span className="text-[10px] ml-2" style={{ color: 'var(--aegis-danger)' }}>{errors.channel}</span>}
      </div>

      <div className="flex items-center gap-2 mb-2">
        <select value={targetType} onChange={e => setTargetType(e.target.value)} className="px-2 py-1 rounded text-xs"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-text)' }}>
          <option value="WIFI">WiFi</option>
          <option value="BLE">BLE</option>
        </select>
        <select value={antennaMode} onChange={e => setAntennaMode(e.target.value)} className="px-2 py-1 rounded text-xs"
                style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-text)' }}>
          <option value="omni">Omni (stock)</option>
          <option value="directional">Directional (panel/yagi)</option>
        </select>
        <label className="flex items-center gap-1" style={{ color: 'var(--aegis-muted)' }}>
          <input type="checkbox" checked={audioOn} onChange={e => setAudioOn(e.target.checked)} /> Audio
        </label>
        <div className="flex-1" />
        <button onClick={onStartHunt} className="px-4 py-1.5 rounded text-xs font-bold"
                style={{ background: 'var(--aegis-accent)', color: '#fff' }}>Start Hunt</button>
      </div>

      {/* Antenna guidance */}
      <div className="px-2 py-1.5 rounded text-[10px] leading-relaxed" style={{ background: 'var(--aegis-bg)', border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
        {antennaMode === 'directional' ? (
          <>
            <span style={{ color: 'var(--aegis-accent)' }}>Directional antenna selected.</span> Rotate the antenna slowly 360° during a bearing scan — peak RSSI = target direction (±15-30°). Walk that direction, then scan again to triangulate.
          </>
        ) : (
          <>
            <span style={{ color: 'var(--aegis-warning)' }}>Omnidirectional antenna.</span> Walk toward stronger signal. For bearing estimation: face different directions — your body blocks ~3dB at 2.4GHz. Lowest RSSI = target is behind you. For precision, swap to a directional antenna (e.g. Alfa APA-M25-6E) on the RP-SMA connector.
          </>
        )}
      </div>
    </div>
  )
}
