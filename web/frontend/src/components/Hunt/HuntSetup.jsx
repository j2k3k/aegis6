import { useCallback } from 'react'
import { IconMusicNote, IconMusicOff } from '../Icons'
import { useHuntStore, HUNT_MAC_REGEX } from '../../stores/huntStore'
import { showToast } from '../ActionToast'

/**
 * Hunt configuration form — MAC, channel, type, antenna, audio.
 * Now includes: hunt history chips, auto-channel detection on MAC blur.
 */
export function HuntSetup() {
  const targetMac = useHuntStore(s => s.targetMac)
  const targetChannel = useHuntStore(s => s.targetChannel)
  const targetType = useHuntStore(s => s.targetType)
  const antennaMode = useHuntStore(s => s.antennaMode)
  const audioOn = useHuntStore(s => s.audioOn)
  const channelAutoDetected = useHuntStore(s => s.channelAutoDetected)
  const setMac = useHuntStore(s => s.setMac)
  const setChannel = useHuntStore(s => s.setChannel)
  const setTargetType = useHuntStore(s => s.setTargetType)
  const setAntennaMode = useHuntStore(s => s.setAntennaMode)
  const setAudioOn = useHuntStore(s => s.setAudioOn)
  const autoDetectChannel = useHuntStore(s => s.autoDetectChannel)
  const start = useHuntStore(s => s.start)
  const huntHistory = useHuntStore(s => s.huntHistory)
  const loadFromHistory = useHuntStore(s => s.loadFromHistory)
  const clearHistory = useHuntStore(s => s.clearHistory)

  const isValidMac = HUNT_MAC_REGEX.test(targetMac.trim())

  const handleStart = async () => {
    const result = await start()
    if (!result.ok) {
      showToast(result.message, result.kind === 'validation' ? 'warning' : 'error')
      return
    }
    showToast('Hunt started')
  }

  const handleMacBlur = useCallback(() => {
    if (HUNT_MAC_REGEX.test(targetMac.trim()) && !targetChannel.trim()) {
      autoDetectChannel(targetMac)
    }
  }, [targetMac, targetChannel, autoDetectChannel])

  return (
    <div className="flex-1 flex items-center justify-center">
      <div className="w-full max-w-md p-6 rounded-lg"
           style={{ background: 'var(--aegis-bg2)', border: '1px solid var(--aegis-border)' }}>
        <h2 className="text-base font-bold mb-4" style={{ color: 'var(--aegis-text)' }}>
          Configure Hunt Target
        </h2>

        {/* Hunt History chips */}
        {huntHistory.length > 0 && (
          <div className="mb-4">
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-[10px] font-medium" style={{ color: 'var(--aegis-muted)' }}>Recent Targets</span>
              <button onClick={clearHistory} className="text-[9px]"
                      style={{ color: 'var(--aegis-muted)' }}>Clear</button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {huntHistory.slice(0, 5).map(h => (
                <button key={h.mac} onClick={() => loadFromHistory(h)}
                        className="px-2 py-1 rounded text-[10px] font-mono truncate"
                        style={{
                          background: 'var(--aegis-bg)',
                          border: `1px solid ${targetMac === h.mac ? 'var(--aegis-accent)' : 'var(--aegis-border)'}`,
                          color: 'var(--aegis-text)',
                          maxWidth: '180px',
                        }}
                        title={`${h.mac}${h.vendor ? ` (${h.vendor})` : ''}${h.channel ? ` Ch ${h.channel}` : ''}`}>
                  {h.vendor || h.mac.slice(-8)}
                  {h.channel > 0 && <span style={{ color: 'var(--aegis-muted)' }}> Ch{h.channel}</span>}
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="space-y-3">
          <div>
            <label htmlFor="target-mac"
                   className="text-[10px] font-medium block mb-1" style={{ color: 'var(--aegis-muted)' }}>
              Target MAC
            </label>
            <input id="target-mac"
                   type="text" value={targetMac} onChange={e => setMac(e.target.value)}
                   onBlur={handleMacBlur}
                   placeholder="aa:bb:cc:dd:ee:ff"
                   className="w-full px-3 py-2 rounded border text-sm font-mono outline-none"
                   style={{
                     background: 'var(--aegis-bg)',
                     borderColor: targetMac.trim() && !isValidMac ? 'var(--aegis-danger)' : 'var(--aegis-border)',
                     color: 'var(--aegis-text)',
                   }} />
          </div>

          <div className="flex gap-3">
            <div className="flex-1">
              <label htmlFor="target-channel"
                     className="text-[10px] font-medium block mb-1" style={{ color: 'var(--aegis-muted)' }}>
                Channel (optional)
                {channelAutoDetected && (
                  <span className="ml-1" style={{ color: 'var(--aegis-success)', fontStyle: 'italic' }}>(auto-detected)</span>
                )}
              </label>
              <input id="target-channel"
                     type="text" value={targetChannel}
                     onChange={e => { setChannel(e.target.value); useHuntStore.setState({ channelAutoDetected: false }) }}
                     placeholder="auto-detect"
                     className="w-full px-3 py-2 rounded border text-sm outline-none"
                     style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
            </div>
            <div>
              <label className="text-[10px] font-medium block mb-1" style={{ color: 'var(--aegis-muted)' }}>Type</label>
              <div className="flex rounded border overflow-hidden" style={{ borderColor: 'var(--aegis-border)' }}>
                {['WIFI', 'BLE'].map(t => (
                  <button key={t} onClick={() => setTargetType(t)}
                          className="px-3 py-2 text-xs font-medium"
                          style={{
                            background: targetType === t ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                            color: targetType === t ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                          }}>{t}</button>
                ))}
              </div>
            </div>
          </div>

          <div className="flex gap-3">
            <div>
              <label className="text-[10px] font-medium block mb-1" style={{ color: 'var(--aegis-muted)' }}>Antenna</label>
              <div className="flex rounded border overflow-hidden" style={{ borderColor: 'var(--aegis-border)' }}>
                {['omni', 'directional'].map(m => (
                  <button key={m} onClick={() => setAntennaMode(m)}
                          className="px-3 py-2 text-xs font-medium capitalize"
                          style={{
                            background: antennaMode === m ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                            color: antennaMode === m ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                          }}>{m}</button>
                ))}
              </div>
            </div>
            <div className="flex items-end">
              <button onClick={() => setAudioOn(!audioOn)}
                      className="px-3 py-2 rounded border text-xs font-medium flex items-center gap-1"
                      style={{
                        background: audioOn ? 'var(--aegis-success)' : 'var(--aegis-bg)',
                        borderColor: audioOn ? 'var(--aegis-success)' : 'var(--aegis-border)',
                        color: audioOn ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                      }}>
                {audioOn ? <IconMusicNote size={14} /> : <IconMusicOff size={14} />}
                {audioOn ? 'Audio ON' : 'Audio OFF'}
              </button>
            </div>
          </div>

          <button onClick={handleStart}
                  className="w-full py-2.5 rounded text-sm font-bold mt-2"
                  style={{ background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)' }}>
            Start Hunt
          </button>
        </div>
      </div>
    </div>
  )
}
