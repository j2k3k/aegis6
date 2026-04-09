import { useState, useEffect, useRef } from 'react'
import { IconCheck } from '../Icons'
import { apiFetch } from '../../hooks/useApi'
import { useUIStore } from '../../stores/uiStore'
import { withApiKeyHeaders } from '../../lib/apiAuth'

/**
 * Parse an SSE text stream chunk into events.
 * Handles partial lines across chunk boundaries via `buffer`.
 */
function parseSSE(text, buffer) {
  const raw = buffer + text
  const parts = raw.split('\n\n')
  // Last element is either '' (complete) or partial (carry over)
  const carry = parts.pop()
  const events = []
  for (const block of parts) {
    if (!block.trim() || block.startsWith(':')) continue
    let event = 'message', data = ''
    for (const line of block.split('\n')) {
      if (line.startsWith('event: ')) event = line.slice(7)
      else if (line.startsWith('data: ')) data = line.slice(6)
    }
    if (data) {
      try { events.push({ event, data: JSON.parse(data) }) }
      catch { events.push({ event, data: { raw: data } }) }
    }
  }
  return { events, carry }
}

const TOOL_LABELS = {
  query_devices: 'Scanning devices',
  query_device_detail: 'Inspecting device',
  query_alerts: 'Checking alerts',
  query_environment_summary: 'Reading environment',
  query_ble_devices: 'Scanning BLE',
  suggest_whitelist: 'Finding whitelist candidates',
  authorize_device: 'Authorizing device',
  query_airsnitch: 'Checking AirSnitch',
  query_hunt_telemetry: 'Reading hunt telemetry',
}

export function AgentChat() {
  const [available, setAvailable] = useState(false)
  const [loading, setLoading] = useState(true)
  const [history, setHistory] = useState([])
  const [input, setInput] = useState('')
  const [streaming, setStreaming] = useState(false)
  // Live stream state: { tokens, thinking, toolCalls }
  const [live, setLive] = useState(null)
  const scrollRef = useRef(null)
  const abortRef = useRef(null)

  const checkStatus = () => {
    apiFetch('/api/agent/status').then(d => {
      setAvailable(d?.available === true)
      setLoading(false)
    }).catch(err => {
      if (import.meta.env.DEV) console.warn('[agent-chat] status check failed:', err.message)
      setLoading(false)
    })
  }

  useEffect(() => {
    checkStatus()
    // Re-check when tab regains focus (user may have toggled in settings)
    const onFocus = () => checkStatus()
    window.addEventListener('focus', onFocus)
    return () => window.removeEventListener('focus', onFocus)
  }, [])

  useEffect(() => {
    if (!available) return
    apiFetch('/api/agent/history').then(d => { if (d) setHistory(d) }).catch(err => {
      if (import.meta.env.DEV) console.warn('[agent-chat] history fetch failed:', err.message)
    })
  }, [available])

  // Auto-scroll on updates
  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' })
  }, [history, live])

  const handleSend = async () => {
    if (!input.trim() || streaming) return
    const msg = input.trim()
    setInput('')
    setStreaming(true)
    setHistory(prev => [...prev, { role: 'user', content: msg, timestamp: Date.now() / 1000 }])
    setLive({ tokens: '', thinking: null, toolCalls: [] })

    const controller = new AbortController()
    abortRef.current = controller

    try {
      const res = await fetch('/api/agent/chat/stream', {
        method: 'POST',
        headers: withApiKeyHeaders({ 'Content-Type': 'application/json' }),
        credentials: 'same-origin',
        body: JSON.stringify({ message: msg }),
        signal: controller.signal,
      })

      if (!res.ok || !res.body) {
        setLive(null)
        setHistory(prev => [...prev, { role: 'assistant', content: 'Stream failed.', timestamp: Date.now() / 1000 }])
        setStreaming(false)
        return
      }

      const reader = res.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        const chunk = decoder.decode(value, { stream: true })
        const { events, carry } = parseSSE(chunk, buffer)
        buffer = carry

        for (const { event, data } of events) {
          if (event === 'token') {
            setLive(prev => prev ? { ...prev, tokens: prev.tokens + data.text } : prev)
          } else if (event === 'thinking') {
            setLive(prev => prev ? { ...prev, thinking: data.thought } : prev)
          } else if (event === 'tool_call') {
            setLive(prev => prev ? {
              ...prev,
              thinking: null,
              toolCalls: [...prev.toolCalls, { tool: data.tool, status: 'running' }],
            } : prev)
          } else if (event === 'tool_result') {
            setLive(prev => {
              if (!prev) return prev
              const tc = [...prev.toolCalls]
              const last = tc.findLastIndex(t => t.tool === data.tool)
              if (last >= 0) tc[last] = { ...tc[last], status: 'done' }
              return { ...prev, toolCalls: tc }
            })
          } else if (event === 'done') {
            setHistory(prev => [...prev, {
              role: 'assistant', content: data.answer,
              toolsUsed: data.tools_used, timestamp: Date.now() / 1000,
            }])
            setLive(null)
          } else if (event === 'error') {
            setHistory(prev => [...prev, {
              role: 'assistant', content: `Error: ${data.error}`, timestamp: Date.now() / 1000,
            }])
            setLive(null)
          }
        }
      }
    } catch (err) {
      if (err.name !== 'AbortError') {
        setHistory(prev => [...prev, { role: 'assistant', content: `Error: ${err.message}`, timestamp: Date.now() / 1000 }])
      }
      setLive(null)
    } finally {
      setStreaming(false)
      abortRef.current = null
    }
  }

  if (loading) {
    return <div className="px-3 py-4 text-xs text-center" style={{ color: 'var(--aegis-muted)' }}>Checking agent...</div>
  }
  if (!available) {
    return (
      <div className="px-3 py-4 text-center">
        <div className="text-xs" style={{ color: 'var(--aegis-muted)' }}>AI Analyst available</div>
        <button onClick={() => useUIStore.getState().openSettings('services')}
                className="mt-2 px-3 py-1.5 text-[11px] rounded border font-medium"
                style={{
                  background: 'var(--aegis-bg)',
                  borderColor: 'var(--aegis-accent-text)',
                  color: 'var(--aegis-accent-text)',
                }}>
          Configure in Settings
        </button>
      </div>
    )
  }

  return (
    <div className="flex flex-col" style={{ height: '260px' }}>
      {/* Chat history */}
      <div ref={scrollRef} className="flex-1 overflow-auto px-3 py-2 space-y-2">
        {history.map((msg, i) => (
          <div key={i} className={`text-xs ${msg.role === 'user' ? 'text-right' : ''}`}>
            <div className="inline-block px-2 py-1 rounded max-w-[85%]"
                 style={{
                   background: msg.role === 'user' ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                   color: msg.role === 'user' ? 'var(--aegis-on-color)' : 'var(--aegis-text)',
                   whiteSpace: 'pre-wrap', wordBreak: 'break-word',
                 }}>
              {msg.content}
            </div>
            {msg.toolsUsed?.length > 0 && (
              <div className="text-[9px] mt-0.5" style={{ color: 'var(--aegis-muted)' }}>
                used: {msg.toolsUsed.join(', ')}
              </div>
            )}
          </div>
        ))}

        {/* Live streaming state */}
        {live && (
          <div className="text-xs space-y-1">
            {live.thinking && (
              <div className="flex items-center gap-1.5 px-2 py-1 rounded"
                   style={{ background: 'var(--aegis-bg)', color: 'var(--aegis-muted)' }}>
                <span className="inline-block w-1.5 h-1.5 rounded-full animate-pulse" style={{ background: 'var(--aegis-warning)' }} />
                {live.thinking}
              </div>
            )}
            {live.toolCalls.map((tc, i) => (
              <div key={i} className="flex items-center gap-1.5 px-2 py-0.5 text-[10px]"
                   style={{ color: tc.status === 'done' ? 'var(--aegis-success)' : 'var(--aegis-info)' }}>
                {tc.status === 'running'
                  ? <span className="inline-block w-1.5 h-1.5 rounded-full animate-pulse" style={{ background: 'var(--aegis-info)' }} />
                  : <IconCheck size={12} />
                }
                {TOOL_LABELS[tc.tool] || tc.tool}
              </div>
            ))}
            {live.tokens && (
              <div className="inline-block px-2 py-1 rounded max-w-[85%]"
                   style={{ background: 'var(--aegis-bg)', color: 'var(--aegis-text)', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                {live.tokens}
                <span className="inline-block w-1 h-3 ml-0.5 animate-pulse" style={{ background: 'var(--aegis-accent)' }} />
              </div>
            )}
            {!live.tokens && !live.thinking && live.toolCalls.length === 0 && (
              <div className="px-2 py-1" style={{ color: 'var(--aegis-muted)' }}>
                <span className="inline-block w-1.5 h-1.5 rounded-full animate-pulse" style={{ background: 'var(--aegis-accent)' }} /> Connecting...
              </div>
            )}
          </div>
        )}
      </div>

      {/* Input */}
      <div className="flex items-center gap-2 px-3 py-2 border-t" style={{ borderColor: 'var(--aegis-border)' }}>
        <input aria-label="Message to analyst"
               value={input}
               onChange={e => setInput(e.target.value)}
               onKeyDown={e => e.key === 'Enter' && handleSend()}
               placeholder="Ask the analyst..."
               disabled={streaming}
               className="flex-1 px-2 py-1 text-xs rounded border outline-none"
               style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
        {streaming ? (
          <button onClick={() => abortRef.current?.abort()}
                  className="px-3 py-1 text-xs rounded font-medium"
                  style={{ background: 'var(--aegis-danger)', color: 'var(--aegis-on-color)' }}>
            Stop
          </button>
        ) : (
          <button onClick={handleSend} disabled={!input.trim()}
                  className="px-3 py-1 text-xs rounded font-medium"
                  style={{
                    background: input.trim() ? 'var(--aegis-accent)' : 'var(--aegis-bg3)',
                    color: input.trim() ? 'var(--aegis-on-color)' : 'var(--aegis-muted)',
                  }}>
            Send
          </button>
        )}
      </div>
    </div>
  )
}
