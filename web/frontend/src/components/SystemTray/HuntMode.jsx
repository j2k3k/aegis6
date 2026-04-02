import { HuntSetup } from './HuntSetup'
import { RadarDisplay } from './RadarDisplay'
import { useHuntController } from '../../hooks/useHuntController'
import { showToast } from '../ActionToast'

const STATE_LABELS = { idle: 'Idle', acquiring: 'Acquiring...', tracking: 'Tracking', converging: 'CONVERGING', lost: 'Signal Lost' }

export function HuntMode() {
  const {
    telemetry,
    targetMac,
    targetChannel,
    targetType,
    antennaMode,
    audioOn,
    errors,
    bearingAngle,
    rssiHistory,
    isActive,
    bearingDeg,
    compassData,
    setMac,
    setChannel,
    setTargetType,
    setAntennaMode,
    setAudioOn,
    startHunt,
    stopHunt,
    startBearingScan,
    feedBearingSample,
    stopBearingScan,
  } = useHuntController()

  const handleStopHunt = async () => {
    const result = await stopHunt()
    if (!result.ok) {
      showToast(result.message, 'error')
    }
  }

  const handleStartBearingScan = async () => {
    const result = await startBearingScan()
    if (!result.ok) {
      showToast(result.message, 'error')
    }
  }

  const handleFeedBearingSample = async () => {
    const result = await feedBearingSample()
    if (!result.ok) {
      showToast(result.message, 'error')
    }
  }

  const handleStopBearingScan = async () => {
    const result = await stopBearingScan()
    if (!result.ok) {
      showToast(result.message, 'error')
    }
  }

  if (!isActive) {
    return (
      <HuntSetup
        targetMac={targetMac}
        setMac={setMac}
        targetChannel={targetChannel}
        setCh={setChannel}
        targetType={targetType}
        setTargetType={setTargetType}
        antennaMode={antennaMode}
        setAntennaMode={setAntennaMode}
        audioOn={audioOn}
        setAudioOn={setAudioOn}
        errors={errors}
        onStartHunt={startHunt}
      />
    )
  }

  // ── Active Hunt Dashboard ──────────────────────────────────
  return (
    <div className="p-3 text-xs flex flex-col h-full">
      {/* Header */}
      <div className="flex items-center justify-between mb-2 shrink-0">
        <div className="flex items-center gap-2">
          <span className="text-sm font-bold" style={{ color: 'var(--aegis-text)' }}>HUNTING</span>
          <span className="px-1.5 py-0.5 rounded text-[10px] font-bold" style={{
            background: telemetry.state === 'converging' ? 'var(--aegis-success)' : telemetry.state === 'lost' ? 'var(--aegis-danger)' : 'var(--aegis-accent)', color: '#fff',
          }}>{STATE_LABELS[telemetry.state] || telemetry.state}</span>
          <span className="text-[10px] px-1 rounded" style={{ border: '1px solid var(--aegis-border)', color: 'var(--aegis-muted)' }}>
            {telemetry.antenna_mode === 'directional' ? 'Directional' : 'Omni'}
          </span>
        </div>
        <button onClick={handleStopHunt} className="px-3 py-1 rounded text-xs font-bold" style={{ background: 'var(--aegis-danger)', color: '#fff' }}>Stop</button>
      </div>

      {/* Target info */}
      <div className="mb-2 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
        Target: <span style={{ color: 'var(--aegis-accent)' }}>{telemetry.target?.mac}</span>
        {telemetry.target?.channel > 0 && <span> | Ch {telemetry.target.channel}</span>}
        {telemetry.target?.ssid && <span> | {telemetry.target.ssid}</span>}
        <span> | {telemetry.duration_sec}s | {telemetry.samples_total} samples | {telemetry.sample_rate}/s</span>
      </div>

      {/* Radar display component */}
      <RadarDisplay
        telemetry={telemetry}
        bearingDeg={bearingDeg}
        compassData={compassData}
        startBearingScan={handleStartBearingScan}
        feedBearingSample={handleFeedBearingSample}
        stopBearingScan={handleStopBearingScan}
        bearingAngle={bearingAngle}
        rssiHistory={rssiHistory}
      />

      {/* Footer */}
      <div className="flex gap-3 text-[10px]" style={{ color: 'var(--aegis-muted)' }}>
        <span>Peak: {telemetry.peak_rssi} dBm</span>
        <span>Raw: {telemetry.raw_rssi}</span>
        <span>Vel: {telemetry.rssi_velocity > 0 ? '+' : ''}{telemetry.rssi_velocity} dB/s</span>
        <span>Audio: {telemetry.audio_enabled ? `ON (${telemetry.audio_interval_ms}ms)` : 'OFF'}</span>
        {bearingDeg != null && <span style={{ color: 'var(--aegis-accent)' }}>Bearing: {Math.round(bearingDeg)}°</span>}
      </div>

      {/* Antenna tip */}
      {telemetry.antenna_guidance && (
        <div className="mt-1 text-[9px]" style={{ color: 'var(--aegis-muted)', opacity: 0.6 }}>
          {telemetry.antenna_guidance.tip}
        </div>
      )}
    </div>
  )
}
