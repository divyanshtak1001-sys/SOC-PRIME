import { useEffect, useRef, useState, type FormEvent } from 'react'
import { createPortal } from 'react-dom'
import { useLocation } from 'react-router-dom'
import { Bot, Copy, Minimize2, Send, Trash2, Wifi, WifiOff, X } from 'lucide-react'
import { api } from '../lib/api'
import type { AssistantContext, AssistantResponse } from '../lib/types'
import { useApi } from '../lib/hooks'

type Message = { role: 'user' | 'assistant'; text: string; response?: AssistantResponse }
const HISTORY_KEY = 'socprime.assistant.history.v1'
const UNREAD_KEY = 'socprime.assistant.unread.v1'
const PROACTIVE_KEY = 'socprime.assistant.proactive.v1'
const PROACTIVE_SEEN_KEY = 'socprime.assistant.proactive.seen.v1'
const SUGGESTIONS = [
  'What threats were detected in the last hour?',
  'Find failed logins',
  'Investigate suspicious PowerShell',
]

function loadMessages(): Message[] {
  try {
    const raw = sessionStorage.getItem(HISTORY_KEY)
    return raw ? (JSON.parse(raw) as Message[]) : []
  } catch {
    return []
  }
}

function loadUnread(): number {
  try {
    const count = Number(sessionStorage.getItem(UNREAD_KEY))
    return Number.isSafeInteger(count) ? Math.min(100, Math.max(0, count)) : 0
  } catch {
    return 0
  }
}

function proactiveEnabled(): boolean {
  try {
    return localStorage.getItem(PROACTIVE_KEY) !== 'false'
  } catch {
    return true
  }
}

function unsentDraft(): string {
  try {
    return sessionStorage.getItem('socprime.assistant.draft.v1') ?? ''
  } catch {
    return ''
  }
}

function seenContextKeys(): string[] {
  try {
    const raw = localStorage.getItem(PROACTIVE_SEEN_KEY)
    return raw ? (JSON.parse(raw) as string[]) : []
  } catch {
    return []
  }
}

export function AssistantWidget() {
  const [open, setOpen] = useState(false)
  const [question, setQuestion] = useState(unsentDraft)
  const [busy, setBusy] = useState(false)
  const [connected, setConnected] = useState(false)
  const [unread, setUnread] = useState(loadUnread)
  const [messages, setMessages] = useState<Message[]>(loadMessages)
  const [contextMessage, setContextMessage] = useState<AssistantContext | null>(null)
  const [proactive, setProactive] = useState(proactiveEnabled)
  const [contextVisible, setContextVisible] = useState(false)
  const busyRef = useRef(false)
  const openRef = useRef(false)
  const location = useLocation()
  const pageKey = location.pathname.replace(/^\//, '').split('/')[0] ?? ''
  const aiStatus = useApi(() => api.assistantStatus(), [], 30000)
  const logRef = useRef<HTMLDivElement | null>(null)
  const seenRef = useRef<string[]>(seenContextKeys())

  useEffect(() => {
    openRef.current = open
  }, [open])

  // Navigation: refresh live context without ever auto-opening the panel.
  useEffect(() => {
    let cancelled = false
    setContextVisible(false)
    void api.assistantContext(pageKey).then((context) => {
      if (cancelled) return
      setContextMessage(context)
      const key = `${pageKey}|${context.generated_at_utc}`
      if (!proactiveEnabled()) return
      // Deduplicate repeated proactive messages for the same page and snapshot.
      const seen = seenRef.current
      if (seen.includes(key)) return
      seenRef.current = [...seen.slice(-40), key]
      try {
        localStorage.setItem(PROACTIVE_SEEN_KEY, JSON.stringify(seenRef.current))
      } catch {
        /* storage may be disabled */
      }
      setUnread((count) => Math.min(100, count + 1))
    }).catch(() => {
      if (!cancelled) setContextMessage(null)
    })
    return () => { cancelled = true }
  }, [location.pathname, pageKey])

  useEffect(() => {
    try {
      localStorage.setItem(PROACTIVE_KEY, String(proactive))
    } catch {
      /* storage may be disabled */
    }
  }, [proactive])

  useEffect(() => {
    try {
      sessionStorage.setItem(HISTORY_KEY, JSON.stringify(messages.slice(-30)))
    } catch {
      /* storage may be disabled */
    }
  }, [messages])

  useEffect(() => {
    try {
      sessionStorage.setItem(UNREAD_KEY, String(unread))
    } catch {
      /* storage may be disabled */
    }
  }, [unread])

  useEffect(() => {
    try {
      sessionStorage.setItem('socprime.assistant.draft.v1', question)
    } catch {
      /* storage may be disabled */
    }
  }, [question])

  useEffect(() => {
    const source = new EventSource(api.streamUrl())
    source.onopen = () => setConnected(true)
    source.onerror = () => setConnected(false)
    return () => {
      source.close()
    }
  }, [])

  useEffect(() => {
    if (!open) return
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') closePanel()
    }
    window.addEventListener('keydown', closeOnEscape)
    return () => window.removeEventListener('keydown', closeOnEscape)
  }, [open])

  // Reading the conversation clears the unread badge.
  useEffect(() => {
    if (open) {
      setUnread(0)
      setContextVisible(Boolean(contextMessage) && proactive)
    }
  }, [open, contextMessage, proactive])

  useEffect(() => {
    if (open && logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight
    }
  }, [messages, open, busy])

  async function ask(value: string) {
    const prompt = value.trim()
    if (!prompt || busyRef.current) return
    busyRef.current = true
    setQuestion('')
    setMessages((items) => [...items, { role: 'user', text: prompt }])
    setBusy(true)
    try {
      const history = messages.slice(-8).map(({ role, text }) => ({ role, text }))
      const pageContext: Record<string, string | number | boolean | null> = {
        page: contextMessage?.page ?? pageKey,
        event_count: contextMessage?.event_count ?? null,
        alert_count: contextMessage?.alert_count ?? null,
        open_case_count: contextMessage?.open_case_count ?? null,
        collector_count: contextMessage?.collector_count ?? null,
        online_collector_count: contextMessage?.online_collector_count ?? null,
      }
      const response = await api.investigate(prompt, 60, history, pageContext)
      setMessages((items) => [...items, { role: 'assistant', text: response.summary, response }])
      if (!openRef.current) setUnread((count) => Math.min(100, count + 1))
    } catch (error) {
      setMessages((items) => [...items, { role: 'assistant', text: `Investigation unavailable: ${String(error)}` }])
      if (!openRef.current) setUnread((count) => Math.min(100, count + 1))
    } finally {
      busyRef.current = false
      setBusy(false)
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void ask(question)
  }

  function expand() {
    openRef.current = true
    setOpen(true)
  }

  function closePanel() {
    openRef.current = false
    setOpen(false)
  }

  const widget = (
    <div
      className="pointer-events-none fixed z-[1000]"
      style={{
        right: 'max(1rem, env(safe-area-inset-right, 0px))',
        bottom: 'max(1rem, env(safe-area-inset-bottom, 0px))',
      }}
    >
      <div className="pointer-events-auto relative flex flex-col items-end">
        {open && (
          <section
            id="soc-prime-assistant-panel"
            role="dialog"
            aria-label="SOC Prime Investigation Assistant"
            aria-modal="false"
            className="soc-assistant-panel absolute right-0 flex min-w-0 flex-col overflow-hidden rounded-xl border border-soc-border-strong bg-soc-panel shadow-[0_20px_64px_rgba(0,0,0,0.65)] ring-1 ring-white/5"
            style={{
              bottom: 'calc(100% + 0.75rem)',
            }}
          >
            <header className="flex shrink-0 items-center justify-between gap-3 border-b border-soc-border bg-[#151923] px-3 py-2.5">
              <div className="flex min-w-0 items-center gap-2">
                <Bot size={16} strokeWidth={1.8} aria-hidden="true" className="shrink-0 text-[#a99cff]" />
                <div className="min-w-0">
                  <div className="truncate text-[12px] font-semibold text-slate-100">SOC Prime Investigation Assistant</div>
                  <div className="flex flex-wrap items-center gap-1 text-[10px] text-slate-500">
                    {connected ? <Wifi size={11} aria-hidden="true" className="text-emerald-400" /> : <WifiOff size={11} aria-hidden="true" className="text-amber-400" />}
                    {connected ? 'Live context' : 'Event stream reconnecting'} · {aiStatus.data?.configured ? `Gemini ${aiStatus.data.model}` : 'deterministic only'} · read only
                  </div>
                </div>
              </div>
              <div className="flex shrink-0 gap-1">
                <button onClick={() => setMessages([])} aria-label="Clear conversation" title="Clear conversation" className="rounded-md p-1.5 text-slate-500 transition-colors hover:bg-[#222735] hover:text-slate-200"><Trash2 size={14} strokeWidth={1.8} /></button>
                <button onClick={closePanel} aria-label="Minimize assistant" title="Minimize to launcher" className="rounded-md p-1.5 text-slate-500 transition-colors hover:bg-[#222735] hover:text-slate-200"><Minimize2 size={14} strokeWidth={1.8} /></button>
                <button onClick={closePanel} aria-label="Close assistant" title="Close" className="rounded-md p-1.5 text-slate-500 transition-colors hover:bg-[#222735] hover:text-slate-200"><X size={15} strokeWidth={1.8} /></button>
              </div>
            </header>

            <div
              ref={logRef}
              role="log"
              aria-live="polite"
              aria-relevant="additions text"
              aria-busy={busy}
              className="min-h-0 flex-auto space-y-3 overflow-y-auto overscroll-contain p-3"
            >
              {contextMessage && contextVisible && (
                <article className="rounded-md border border-[#51469a]/50 bg-[#211d3d]/50 p-2.5 text-[11px] text-slate-200">
                  <div className="flex items-start justify-between gap-2">
                    <p className="leading-relaxed">{contextMessage.message}</p>
                    <button onClick={() => setContextVisible(false)} aria-label="Dismiss page context" title="Dismiss page context" className="shrink-0 rounded p-0.5 text-slate-500 hover:text-slate-200"><X size={13} /></button>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center justify-between gap-2 text-[9px] text-slate-500">
                    <span>Live snapshot · {new Date(contextMessage.generated_at_utc).toLocaleTimeString()}</span>
                    <label className="flex items-center gap-1"><input type="checkbox" checked={proactive} onChange={(event) => { setProactive(event.target.checked); if (!event.target.checked) setContextVisible(false) }} />Proactive messages</label>
                  </div>
                </article>
              )}
              {messages.length === 0 && (
                <div className="space-y-3">
                  <p className="text-[12px] leading-relaxed text-slate-400">
                    I investigate real stored events and rule matches. {aiStatus.data?.configured ? `Gemini (${aiStatus.data.model}) receives minimized event metadata only; raw event payloads and command lines stay local.` : 'Gemini is not configured; deterministic investigation remains available.'} Model conclusions are hypotheses and cite returned event IDs.
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {SUGGESTIONS.map((suggestion) => <button key={suggestion} onClick={() => void ask(suggestion)} className="rounded-md border border-soc-border-strong px-2 py-1 text-left text-[10px] text-slate-400 transition-colors hover:border-[#7769d6] hover:text-slate-200">{suggestion}</button>)}
                  </div>
                </div>
              )}
              {messages.map((message, index) => (
                <article key={`${index}-${message.role}`} className={`rounded-lg p-2.5 text-[11.5px] ${message.role === 'user' ? 'ml-8 bg-[#282348] text-slate-200' : 'mr-3 border border-soc-border bg-[#151923] text-slate-300'}`}>
                  <div className="whitespace-pre-wrap leading-relaxed">{message.text}</div>
                  {message.response && (
                    <>
                      <div className="mt-2 text-[10px] text-slate-500">{message.response.findings.length} deterministic finding(s) · {message.response.evidence.length} evidence items · {message.response.ai_status}</div>
                      {message.response.ai_analysis && (
                        <div className="mt-2 space-y-2 rounded-md border border-[#51469a]/50 bg-[#211d3d]/50 p-2.5">
                          <div className="flex items-center justify-between gap-2 text-[10px] font-semibold uppercase tracking-wide text-[#c1b8ff]">Gemini investigation hypothesis<span className="shrink-0">{message.response.ai_analysis.severity} · {(message.response.ai_analysis.confidence * 100).toFixed(0)}%</span></div>
                          <p className="text-[11px] leading-relaxed text-slate-200">{message.response.ai_analysis.summary}</p>
                          {!!message.response.ai_analysis.evidence_refs.length && <div className="break-all font-mono text-[9px] text-[#aaa0fb]">Evidence: {message.response.ai_analysis.evidence_refs.join(', ')}</div>}
                          {message.response.ai_analysis.hypotheses.length > 0 && <List title="Hypotheses" items={message.response.ai_analysis.hypotheses} />}
                          {message.response.ai_analysis.next_steps.length > 0 && <List title="Next steps" items={message.response.ai_analysis.next_steps} />}
                          {message.response.ai_analysis.uncertainty.length > 0 && <List title="Uncertainty" items={message.response.ai_analysis.uncertainty} />}
                        </div>
                      )}
                      {!message.response.ai_analysis && message.response.ai_status !== 'ready' && <p className="mt-2 text-[10px] text-amber-300">AI analysis unavailable ({message.response.ai_status}); showing deterministic evidence only.</p>}
                      {message.response.findings.map((finding) => <div key={finding.alert_uid} className="mt-2 rounded-md bg-[#0d1015] p-2"><span className="font-medium text-amber-300">{finding.severity.toUpperCase()}</span> {finding.title}<div className="mt-1 break-all font-mono text-[9px] text-[#aaa0fb]">{finding.event_uids.join(', ')}</div></div>)}
                      <details className="mt-2 rounded-md border border-soc-border bg-[#0d1015]">
                        <summary className="cursor-pointer px-2 py-1.5 text-[10px] text-slate-400">Technical evidence ({message.response.evidence.length})</summary>
                        <div className="max-h-32 space-y-1 overflow-auto px-2 pb-2">
                          {message.response.evidence.slice(0, 8).map((event) => <div key={event.event_uid} className="break-all text-[9px] text-slate-500">{event.event_time_utc} · EID {event.event_id} · {event.host} · {event.event_uid}</div>)}
                        </div>
                      </details>
                      <ul className="mt-2 list-disc pl-4 text-[9px] text-amber-300/70">{message.response.uncertainty.map((item) => <li key={item}>{item}</li>)}</ul>
                    </>
                  )}
                  {message.role === 'assistant' && <button onClick={() => void navigator.clipboard?.writeText(message.text)} aria-label="Copy assistant summary" title="Copy summary" className="mt-2 flex items-center gap-1 text-[9px] text-slate-500 hover:text-slate-200"><Copy size={11} />Copy summary</button>}
                </article>
              ))}
              {busy && <div className="flex items-center gap-2 text-[11px] text-slate-500"><span className="h-1.5 w-1.5 animate-pulse rounded-full bg-[#a99cff]" />Investigating retrieved evidence…</div>}
            </div>

            <form onSubmit={submit} className="grid shrink-0 grid-cols-[minmax(0,1fr)_auto] gap-2 border-t border-soc-border bg-[#11141b] p-2.5">
              <input aria-label="Ask the SOC Prime assistant" value={question} onChange={(event) => setQuestion(event.target.value)} maxLength={500} placeholder="Ask about current stored telemetry…" className="min-w-0 rounded-md border border-soc-border-strong bg-[#0d1015] px-2.5 py-2 text-[11px] text-slate-200 outline-none focus:border-[#7769d6]" />
              <button type="submit" disabled={busy || !question.trim()} aria-label="Send question" title="Send question" className="inline-flex min-w-10 items-center justify-center rounded-md bg-[#51469a] px-2.5 text-white transition-colors hover:bg-[#6256b0] disabled:opacity-40"><Send size={14} strokeWidth={1.8} /></button>
            </form>
          </section>
        )}

        <button
          onClick={open ? closePanel : expand}
          aria-label={open ? 'Hide assistant panel' : 'Open SOC Prime assistant'}
          aria-expanded={open}
          aria-controls={open ? 'soc-prime-assistant-panel' : undefined}
          title={open ? 'Hide assistant panel' : 'Open SOC Prime assistant'}
          className="relative z-10 flex h-12 w-12 items-center justify-center rounded-full border border-[#9d8ffb]/50 bg-[#211d3d] text-[#c1b8ff] shadow-[0_8px_28px_rgba(0,0,0,0.55)] transition-colors hover:bg-[#30295a] focus-visible:outline-offset-4"
        >
          <Bot size={20} strokeWidth={1.8} aria-hidden="true" />
          {unread > 0 && (
            <span aria-live="polite" className="absolute -right-1 -top-1 min-w-[18px] rounded-full border border-[#10131a] bg-rose-500 px-1 text-center text-[10px] font-semibold leading-[18px] text-white">
              {unread > 99 ? '99+' : unread}
              <span className="sr-only">{unread} unread assistant notifications</span>
            </span>
          )}
        </button>
      </div>
    </div>
  )

  return createPortal(widget, document.body)
}

function List({ title, items }: { title: string; items: string[] }) {
  return <div><div className="text-[9px] font-semibold uppercase text-slate-500">{title}</div><ul className="mt-0.5 list-disc pl-4 text-[10px] text-slate-300">{items.map((item) => <li key={item}>{item}</li>)}</ul></div>
}
