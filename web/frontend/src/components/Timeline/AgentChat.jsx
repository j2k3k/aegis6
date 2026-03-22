import { useState, useEffect } from 'react'

export function AgentChat() {
  const [available, setAvailable] = useState(false)
  const [loading, setLoading] = useState(true)
  const [history, setHistory] = useState([])
  const [input, setInput] = useState('')
  const [sending, setSending] = useState(false)

  // Check agent status
  useEffect(() => {
    const checkStatus = async () => {
      try {
        const res = await fetch('/api/agent/status')
        const data = await res.json()
        setAvailable(data.available === true)
      } catch (err) {
        console.warn('[AgentChat] status check error: ' + err.message)
        setAvailable(false)
      }
      setLoading(false)
    }
    checkStatus()
  }, [])


  // Load history
  useEffect(() => {
    if (!available) return
    const loadHistory = async () => {
      try {
        const res = await fetch('/api/agent/history')
        const data = await res.json()
        setHistory(data)
      } catch (err) {
        console.warn('[AgentChat] history load error: ' + err.message)
      }
    }
    loadHistory()
  }, [available])

  const handleSend = async () => {
    if (!input.trim() || sending) return
    const msg = input.trim()
    setInput('')
    setSending(true)
    setHistory(prev => [...prev, { role: 'user', content: msg, timestamp: Date.now() / 1000 }])
    try {
      const res = await fetch('/api/agent/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: msg }),
      })
      const data = await res.json()
      if (data.reply) {
        setHistory(prev => [...prev, { role: 'assistant', content: data.reply, timestamp: data.timestamp }])
      }
    } catch (err) {
      console.warn('[AgentChat] send error: ' + err.message)
    }
    setSending(false)
  }

  if (loading) {
    return <div className="px-3 py-4 text-xs text-center" style={{ color: 'var(--aegis-muted)' }}>Checking agent...</div>
  }

  if (!available) {
    return (
      <div className="px-3 py-4 text-xs text-center" style={{ color: 'var(--aegis-muted)' }}>
        Aegis Analyst not configured
      </div>
    )
  }

  return (
    <div className="flex flex-col" style={{ height: '220px' }}>
      {/* Chat history */}
      <div className="flex-1 overflow-auto px-3 py-2 space-y-2">
        {history.map((msg, i) => (
          <div key={i} className={`text-xs ${msg.role === 'user' ? 'text-right' : ''}`}>
            <div className="inline-block px-2 py-1 rounded max-w-[80%]"
                 style={{
                   background: msg.role === 'user' ? 'var(--aegis-accent)' : 'var(--aegis-bg)',
                   color: msg.role === 'user' ? '#fff' : 'var(--aegis-text)',
                 }}>
              {msg.content}
            </div>
          </div>
        ))}
        {sending && (
          <div className="text-xs" style={{ color: 'var(--aegis-muted)' }}>Thinking...</div>
        )}
      </div>

      {/* Input */}
      <div className="flex items-center gap-2 px-3 py-2 border-t" style={{ borderColor: 'var(--aegis-border)' }}>
        <input value={input}
               onChange={e => setInput(e.target.value)}
               onKeyDown={e => e.key === 'Enter' && handleSend()}
               placeholder="Ask the analyst..."
               className="flex-1 px-2 py-1 text-xs rounded border outline-none"
               style={{ background: 'var(--aegis-bg)', borderColor: 'var(--aegis-border)', color: 'var(--aegis-text)' }} />
        <button onClick={handleSend} disabled={sending || !input.trim()}
                className="px-3 py-1 text-xs rounded font-medium"
                style={{
                  background: input.trim() ? 'var(--aegis-accent)' : 'var(--aegis-bg3)',
                  color: input.trim() ? '#fff' : 'var(--aegis-muted)',
                }}>
          Send
        </button>
      </div>
    </div>
  )
}
