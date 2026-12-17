import { useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { BrainCircuit, ClipboardList, ExternalLink } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { SmartFilterBar, type SmartFilterValues } from '../components/SmartFilterBar'
import { ErrorState, LoadingState, Panel, SeverityBadge } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import type { AssistantResponse, CompactEvent, NormalizedEvent } from '../lib/types'
import { fmtTimeShort } from '../lib/format'

export default function Investigation() {
  const [smartFilters, setSmartFilters] = useState<SmartFilterValues>({
    rawQuery: '',
    windowMinutes: 60,
  })
  const [cursor, setCursor] = useState<string | undefined>()
  const [selected, setSelected] = useState<NormalizedEvent | null>(null)
  const [question, setQuestion] = useState('Summarize suspicious activity and its limitations')
  const [analysis, setAnalysis] = useState<AssistantResponse | null>(null)
  const [busy, setBusy] = useState(false)
  const [aiError, setAiError] = useState<string | null>(null)
  const [aiHistory, setAiHistory] = useState<{ role: 'user' | 'assistant'; text: string }[]>([])
  const [searchParams, setSearchParams] = useSearchParams()
  const requestedEventUid = searchParams.get('event_uid')
  const activeKeyRef = useRef('')

  const windowMinutes = smartFilters.windowMinutes ?? 60
  const filterKey = JSON.stringify({ ...smartFilters, windowMinutes })
  useEffect(() => {
    if (activeKeyRef.current !== filterKey) {
      activeKeyRef.current = filterKey
      setCursor(undefined)
    }
  }, [filterKey])

  const events = useApi(
    () =>
      api.listEventsCompact({
        search: smartFilters.search || undefined,
        host: smartFilters.host || undefined,
        host_contains: smartFilters.host_contains || undefined,
        channel: smartFilters.channel || undefined,
        provider: smartFilters.provider || undefined,
        event_id: smartFilters.event_id,
        event_ids: smartFilters.event_ids?.length ? smartFilters.event_ids.join(',') : undefined,
        sid: smartFilters.sid || undefined,
        user: smartFilters.user || undefined,
        process: smartFilters.process || undefined,
        ip: smartFilters.ip || undefined,
        domain: smartFilters.domain || undefined,
        file_hash: smartFilters.file_hash || undefined,
        start_time: smartFilters.start_time || new Date(Date.now() - windowMinutes * 60_000).toISOString(),
        end_time: smartFilters.end_time || undefined,
        cursor,
        limit: 50,
      }),
    [filterKey, cursor],
    15000,
  )

  useEffect(() => {
    const stream = new EventSource(api.streamUrl())
    stream.addEventListener('event', () => void events.refresh(true))
    return () => stream.close()
  }, [events.refresh])

  async function inspect(event: CompactEvent) {
    setSearchParams({ event_uid: event.event_uid })
    try {
      setSelected(await api.getEvent(event.event_uid))
    } catch {
      setSelected(null)
    }
  }

  useEffect(() => {
    if (!requestedEventUid) return
    void api.getEvent(requestedEventUid).then(setSelected).catch(() => setSelected(null))
  }, [requestedEventUid])

  async function runInvestigation() {
    const prompt = question.trim()
    if (!prompt || busy) return
    setBusy(true)
    setAiError(null)
    setAiHistory((current) => [...current.slice(-7), { role: 'user' as const, text: prompt }])
    try {
      const result = await api.investigate(prompt, windowMinutes, aiHistory.slice(-8), {
        page: 'investigation',
        host: smartFilters.host || null,
        event_id: smartFilters.event_id != null ? String(smartFilters.event_id) : null,
        window_minutes: windowMinutes,
        selected_event_uid: selected?.event_uid ?? requestedEventUid,
      })
      setAnalysis(result)
      setAiHistory((current) => [...current.slice(-7), { role: 'assistant' as const, text: result.summary }])
    } catch (error) {
      setAiError(String(error))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Investigation"
        subtitle="Search stored event evidence by natural language, exact indicators, or entity pivots, and request bounded AI-assisted analysis"
      />
      <PageBody>
        <Panel title="Evidence search" dense>
          <SmartFilterBar
            module="investigation"
            placeholder='Search events, users, processes, hashes, domains, IPs, or plain language (e.g. "Find activity after the suspicious PowerShell event")…'
            values={smartFilters}
            onChange={setSmartFilters}
            onClearAll={() => setSmartFilters({ rawQuery: '', windowMinutes: 60 })}
          />
          <div className="px-3 py-2 text-[10.5px] text-slate-500">
            {events.data
              ? `${events.data.events.length} shown of ${events.data.total_matching.toLocaleString()} matching (${events.data.total_stored.toLocaleString()} total stored)${events.data.next_cursor ? ' · more pages available' : ''}`
              : 'Event pages are fetched from the backend store.'}
          </div>
          {events.loading && !events.data ? (
            <LoadingState label="Searching persisted evidence…" />
          ) : events.error ? (
            <ErrorState error={events.error} onRetry={() => void events.refresh()} />
          ) : !events.data?.events.length ? (
            <div className="p-4 text-[12px] text-slate-500">
              No matching events found for these filters.
            </div>
          ) : (
            <ol className="divide-y divide-[#1c212c]">
              {events.data.events.map((event) => (
                <li key={event.event_uid} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 hover:bg-[#151922]/70">
                  <button onClick={() => void inspect(event)} className="min-w-0 flex-1 text-left">
                    <span className="block truncate text-[11.5px] text-slate-200">
                      EID {event.event_id} · {event.provider ?? 'Unknown provider'} · {event.host} — {event.short_description}
                    </span>
                    <span className="text-[10px] text-slate-500">
                      {fmtTimeShort(event.event_time_utc)} · {event.channel} · record {event.record_id}
                      {event.user ? ` · user ${event.user}` : ''}
                      {event.network_summary ? ` · ${event.network_summary}` : ''}
                    </span>
                  </button>
                  <button
                    aria-label={`Open event ${event.event_uid}`}
                    onClick={() => void inspect(event)}
                    className="rounded p-1.5 text-slate-500 hover:text-slate-200"
                  >
                    <ExternalLink size={13} />
                  </button>
                </li>
              ))}
            </ol>
          )}
          {events.data?.next_cursor && (
            <div className="border-t border-[#232836] p-2 text-center">
              <button
                onClick={() => setCursor(events.data?.next_cursor ?? undefined)}
                className="text-[11px] text-[#aaa0fb] hover:underline"
              >
                Next event page
              </button>
            </div>
          )}
          {selected && (
            <div className="border-t border-[#232836] p-3">
              <div className="mb-2 flex items-center justify-between">
                <h3 className="text-[11px] font-semibold text-slate-200">Event evidence · EID {selected.event_id}</h3>
                <button onClick={() => setSelected(null)} className="text-[10px] text-slate-500 hover:text-white">
                  Close
                </button>
              </div>
              <dl className="grid grid-cols-1 gap-1 text-[10px] sm:grid-cols-2">
                <Field label="Event UID" value={selected.event_uid} />
                <Field label="Event time UTC" value={selected.event_time_utc} />
                <Field label="Ingested UTC" value={selected.ingested_at_utc} />
                <Field label="Provider / channel" value={`${selected.provider ?? 'unknown'} · ${selected.channel}`} />
                <Field label="Host / record" value={`${selected.host} · ${selected.record_id}`} />
                <Field label="SHA-256" value={selected.raw_sha256} />
              </dl>
              <details open className="mt-2">
                <summary className="cursor-pointer text-[10px] text-slate-500">Normalized event data</summary>
                <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded bg-[#0d1015] p-2 text-[9.5px] text-slate-300">
                  {JSON.stringify(selected.data, null, 2)}
                </pre>
              </details>
              <details className="mt-2">
                <summary className="cursor-pointer text-[10px] text-slate-500">Original raw XML</summary>
                <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded bg-[#0d1015] p-2 text-[9.5px] text-slate-400">
                  {selected.raw}
                </pre>
              </details>
            </div>
          )}
        </Panel>

        <Panel className="mt-3" title="Evidence-backed AI investigation" dense>
          <div className="flex flex-wrap gap-2 p-3">
            <input
              aria-label="Investigation question"
              value={question}
              onChange={(event) => setQuestion(event.target.value)}
              maxLength={500}
              className="min-w-56 flex-1 rounded border border-[#30364a] bg-[#0d1015] px-2 py-1.5 text-[11px] text-slate-200"
            />
            <button
              disabled={busy || !question.trim()}
              onClick={() => void runInvestigation()}
              className="inline-flex items-center gap-1.5 rounded bg-[#51469a] px-3 py-1.5 text-[11px] text-white disabled:opacity-50"
            >
              <BrainCircuit size={13} />
              {busy ? 'Investigating…' : 'Investigate'}
            </button>
          </div>
          {aiError && (
            <div className="px-3 pb-3">
              <ErrorState error={aiError} />
            </div>
          )}
          {analysis && (
            <div className="space-y-2 border-t border-[#232836] p-3">
              <p className="text-[10px] text-slate-500">
                Question: {aiHistory.filter((turn) => turn.role === 'user').at(-1)?.text ?? question}
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={analysis.ai_analysis?.severity ?? analysis.severity} />
                <span className="text-[10px] text-slate-500">
                  {analysis.mode} · {analysis.ai_status} ·{' '}
                  {Math.round((analysis.ai_analysis?.confidence ?? analysis.confidence) * 100)}% confidence
                </span>
              </div>
              <p className="text-[12px] text-slate-200">{analysis.ai_analysis?.summary ?? analysis.summary}</p>
              <p className="text-[10px] text-slate-500">
                Evaluated {analysis.evaluation.evaluated_events.toLocaleString()} /{' '}
                {analysis.evaluation.total_eligible_events.toLocaleString()} events · {analysis.evaluation.rules_executed} rules ·{' '}
                {analysis.evaluation.findings_total} deterministic findings · {analysis.evaluation.latency_ms.toFixed(0)} ms
              </p>
              {analysis.ai_analysis?.suspicious_behaviors.map((line) => (
                <p key={line} className="text-[11px] text-amber-200">
                  Model assessment · {line}
                </p>
              ))}
              {analysis.ai_analysis?.hypotheses.map((line) => (
                <p key={line} className="text-[11px] text-amber-200">
                  Hypothesis · {line}
                </p>
              ))}
              {analysis.evidence.length > 0 && (
                <div>
                  <h3 className="text-[10px] font-semibold uppercase text-slate-500">Verified event timeline</h3>
                  <ol className="mt-1 space-y-1">
                    {[...analysis.evidence]
                      .sort((a, b) => a.event_time_utc.localeCompare(b.event_time_utc))
                      .map((event) => (
                        <li key={event.event_uid} className="text-[10px] text-slate-400">
                          {fmtTimeShort(event.event_time_utc)} · EID {event.event_id} · {event.host} ·{' '}
                          {event.provider ?? 'unknown provider'} · {event.channel} · {event.summary}
                        </li>
                      ))}
                  </ol>
                </div>
              )}
              {analysis.ai_analysis?.attack_patterns.map((line) => (
                <p key={line} className="text-[11px] text-orange-200">
                  Possible pattern · {line}
                </p>
              ))}
              {analysis.ai_analysis?.mitre_mappings.map((line) => (
                <p key={line} className="text-[11px] text-[#aaa0fb]">
                  ATT&amp;CK · {line}
                </p>
              ))}
              {analysis.findings.map((finding) => (
                <div key={finding.alert_uid} className="rounded border border-[#30364a] p-2 text-[11px] text-slate-300">
                  <b>{finding.title}</b> · {finding.rule_id} · {finding.event_uids.length} evidence reference(s)
                </div>
              ))}
              {analysis.ai_analysis?.investigation_recommendations.map((line) => (
                <div key={line} className="text-[11px] text-slate-400">
                  Investigate · {line}
                </div>
              ))}
              {analysis.ai_analysis?.containment_recommendations.map((line) => (
                <div key={line} className="text-[11px] text-amber-300">
                  Proposed containment · human approval required · {line}
                </div>
              ))}
              {analysis.ai_analysis?.next_steps.map((line) => (
                <div key={line} className="text-[11px] text-slate-400">
                  Recommended · {line}
                </div>
              ))}
              {analysis.uncertainty.map((line) => (
                <div key={line} className="text-[10px] text-slate-600">
                  Limitation · {line}
                </div>
              ))}
              <div className="break-all text-[9px] text-[#aaa0fb]">
                AI evidence refs: {analysis.ai_analysis?.evidence_refs.join(', ') || 'none'}
              </div>
            </div>
          )}
          {!analysis && !aiError && (
            <p className="flex items-center gap-2 px-3 pb-3 text-[10px] text-slate-500">
              <ClipboardList size={12} />
              Model analysis is optional; deterministic findings and stored event records are the evidence source.
            </p>
          )}
        </Panel>
      </PageBody>
    </>
  )
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-slate-600">{label}</dt>
      <dd className="break-all font-mono text-slate-400">{value}</dd>
    </div>
  )
}
