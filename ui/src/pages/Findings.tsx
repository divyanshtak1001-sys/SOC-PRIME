import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Loader2,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
} from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { SmartFilterBar, type SmartFilterValues } from '../components/SmartFilterBar'
import { EmptyState, ErrorState, LoadingState, Panel, SeverityBadge, StatusBadge } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import type { FindingItem, NormalizedEvent } from '../lib/types'
import { fmtTimeShort, fmtUtc } from '../lib/format'

export default function Findings() {
  const [smartFilters, setSmartFilters] = useState<SmartFilterValues>({
    rawQuery: '',
    windowMinutes: 60,
  })
  const [minConfidence, setMinConfidence] = useState<number>(0)
  const [additional, setAdditional] = useState<FindingItem[]>([])
  const [expandedEvidence, setExpandedEvidence] = useState<Record<string, boolean>>({})
  const [rawEventsByUid, setRawEventsByUid] = useState<Record<string, NormalizedEvent>>({})
  const [loadingRawUid, setLoadingRawUid] = useState<Record<string, boolean>>({})

  const windowMinutes = smartFilters.windowMinutes ?? 60
  const searchQuery =
    smartFilters.search ||
    smartFilters.user ||
    smartFilters.process ||
    smartFilters.ip ||
    smartFilters.domain ||
    smartFilters.event_id?.toString() ||
    ''

  const findings = useApi(
    () =>
      api.findings(windowMinutes, searchQuery, '', 100, undefined, {
        host: smartFilters.host,
        host_contains: smartFilters.host_contains,
        severities: smartFilters.severities?.join(','),
        statuses: smartFilters.statuses?.join(','),
        rule_id: smartFilters.rule_id,
        mitre: smartFilters.mitre,
        min_confidence: minConfidence > 0 ? minConfidence : undefined,
        start_time: smartFilters.start_time,
        end_time: smartFilters.end_time,
      }),
    [
      windowMinutes,
      searchQuery,
      smartFilters.host,
      smartFilters.host_contains,
      smartFilters.severities?.join(','),
      smartFilters.statuses?.join(','),
      smartFilters.rule_id,
      smartFilters.mitre,
      minConfidence,
      smartFilters.start_time,
      smartFilters.end_time,
    ],
    15000,
  )

  const rows = [...(findings.data?.items ?? []), ...additional]

  useEffect(() => {
    setAdditional([])
  }, [smartFilters, minConfidence])

  useEffect(() => {
    const stream = new EventSource(api.streamUrl())
    stream.addEventListener('event', () => void findings.refresh(true))
    return () => stream.close()
  }, [findings.refresh])

  async function changeStatus(item: FindingItem, status: 'acknowledged' | 'investigating' | 'resolved' | 'new') {
    try {
      await api.setAlertStatus(item.finding.alert_uid, status)
      await findings.refresh(true)
      setAdditional([])
    } catch {
      await findings.refresh(true)
    }
  }

  async function loadMore() {
    const cursor = findings.data?.next_cursor
    if (!cursor) return
    const page = await api.findings(windowMinutes, searchQuery, '', 100, cursor, {
      host: smartFilters.host,
      host_contains: smartFilters.host_contains,
      severities: smartFilters.severities?.join(','),
      statuses: smartFilters.statuses?.join(','),
      rule_id: smartFilters.rule_id,
      mitre: smartFilters.mitre,
      min_confidence: minConfidence > 0 ? minConfidence : undefined,
      start_time: smartFilters.start_time,
      end_time: smartFilters.end_time,
    })
    setAdditional((current) => [...current, ...page.items])
  }

  async function loadFullEvent(eventUid: string) {
    if (rawEventsByUid[eventUid] || loadingRawUid[eventUid]) return
    setLoadingRawUid((prev) => ({ ...prev, [eventUid]: true }))
    try {
      const full = await api.getEvent(eventUid)
      setRawEventsByUid((prev) => ({ ...prev, [eventUid]: full }))
    } finally {
      setLoadingRawUid((prev) => ({ ...prev, [eventUid]: false }))
    }
  }

  const hasFiltersActive = Boolean(
    smartFilters.rawQuery ||
      smartFilters.severities?.length ||
      smartFilters.statuses?.length ||
      smartFilters.host ||
      smartFilters.rule_id ||
      smartFilters.mitre ||
      minConfidence > 0,
  )

  return (
    <>
      <PageHeader
        title="Findings"
        subtitle="Clear security findings with plain-language explanations, impact context, and expandable evidence"
        actions={
          <button
            onClick={() => void findings.refresh()}
            aria-label="Refresh findings"
            className="rounded border border-[#2a3040] p-1.5 text-slate-400 hover:text-white"
            title="Refresh"
          >
            <RefreshCw size={13} />
          </button>
        }
      />
      <PageBody>
        <Panel title="Evidence-backed findings" dense>
          <SmartFilterBar
            module="findings"
            placeholder='Filter findings (e.g. "unresolved high-severity findings", T1059.001, host:win11, socp-log-cleared)…'
            values={smartFilters}
            onChange={setSmartFilters}
            onClearAll={() => {
              setSmartFilters({ rawQuery: '', windowMinutes: 60 })
              setMinConfidence(0)
            }}
            severityOptions={[
              { value: 'critical', label: 'Critical' },
              { value: 'high', label: 'High' },
              { value: 'medium', label: 'Medium' },
              { value: 'low', label: 'Low' },
              { value: 'informational', label: 'Informational' },
            ]}
            statusOptions={[
              { value: 'new', label: 'New' },
              { value: 'acknowledged', label: 'Acknowledged' },
              { value: 'investigating', label: 'Investigating' },
              { value: 'escalated', label: 'Escalated' },
              { value: 'resolved', label: 'Resolved' },
            ]}
            extraControls={
              <label className="flex items-center gap-1.5 text-[11px] text-slate-400">
                Min confidence:
                <select
                  aria-label="Minimum confidence filter"
                  value={minConfidence}
                  onChange={(e) => setMinConfidence(Number(e.target.value))}
                  className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-0.5 text-[11px] text-slate-200"
                >
                  <option value={0}>Any</option>
                  <option value={0.5}>50%+</option>
                  <option value={0.75}>75%+</option>
                  <option value={0.9}>90%+</option>
                </select>
              </label>
            }
          />

          {findings.data && (
            <div className="grid grid-cols-2 gap-2 border-b border-[#232836] p-3 text-[11px] sm:grid-cols-4">
              <Coverage label="Eligible events" value={findings.data.evaluation.total_eligible_events.toLocaleString()} />
              <Coverage label="Evaluated" value={findings.data.evaluation.evaluated_events.toLocaleString()} />
              <Coverage
                label="Rules executed"
                value={`${findings.data.evaluation.rules_executed}/${findings.data.evaluation.rules_loaded}`}
              />
              <Coverage
                label="Evaluation"
                value={
                  findings.data.evaluation.truncated
                    ? `${findings.data.evaluation.skipped_events.toLocaleString()} skipped`
                    : 'Complete'
                }
                warning={findings.data.evaluation.truncated}
              />
              {findings.data.evaluation.channels_without_events.length > 0 && (
                <p className="col-span-full text-amber-300">
                  Configured channels with no events in this window (availability unknown):{' '}
                  {findings.data.evaluation.channels_without_events.join(', ')}
                </p>
              )}
              {findings.data.evaluation.unavailable_channels.length > 0 && (
                <p className="col-span-full text-red-300">
                  Collector reports unavailable channels: {findings.data.evaluation.unavailable_channels.join(', ')}
                </p>
              )}
            </div>
          )}

          {findings.loading && !findings.data ? (
            <LoadingState label="Evaluating stored events against checked-in rules…" />
          ) : findings.error ? (
            <ErrorState error={findings.error} onRetry={() => void findings.refresh()} />
          ) : rows.length === 0 ? (
            <EmptyState
              title={
                hasFiltersActive
                  ? 'No matching findings found for these filters.'
                  : findings.data?.evaluation.applicable_rules_count
                    ? 'No rule matched'
                    : 'No applicable rule for observed event types'
              }
              message={
                hasFiltersActive
                  ? 'Adjust or clear your active filters to view findings in this time window.'
                  : `${findings.data?.evaluation.applicable_rules_count ?? 0} rule(s) were applicable to these event types; ${findings.data?.evaluation.rules_executed ?? 0} rules executed. No match does not establish that a host is safe.`
              }
              icon={<ScanSearch size={28} />}
            />
          ) : (
            <div className="divide-y divide-[#1c212c]">
              {rows.map((item) => {
                const isOpen = Boolean(expandedEvidence[item.finding.alert_uid])
                const affectedHost = item.affected_system?.host ?? item.finding.host
                const affectedUser = item.affected_system?.user ?? item.related_user
                const affectedProcess = item.affected_system?.process ?? item.related_process
                const mitreList = item.mitre_techniques ?? []

                return (
                  <article key={item.finding.alert_uid} id={item.finding.alert_uid} className="space-y-3 px-4 py-3.5">
                    {/* Header */}
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <ShieldAlert size={15} className="text-[#aaa0fb]" />
                          <h3 className="text-[13.5px] font-semibold text-slate-100">
                            {item.plain_title || item.finding.title}
                          </h3>
                          {item.finding.correlation && (
                            <span className="rounded border border-violet-400/30 bg-violet-400/10 px-1.5 py-0.5 text-[10px] text-violet-300">
                              Correlated pattern
                            </span>
                          )}
                        </div>
                        <div className="font-mono text-[10px] text-slate-500">
                          {item.finding.alert_uid} · Rule {item.finding.rule_id}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={item.finding.severity} />
                        <StatusBadge status={item.status} />
                      </div>
                    </div>

                    {/* Understandable Summary Grid */}
                    <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                      <div className="rounded border border-[#232836] bg-[#0f1218] p-2.5">
                        <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                          What happened
                        </div>
                        <p className="mt-1 text-[12px] leading-relaxed text-slate-200">
                          {item.what_happened || item.finding.description}
                        </p>
                      </div>
                      <div className="rounded border border-[#232836] bg-[#0f1218] p-2.5">
                        <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                          Why it matters
                        </div>
                        <p className="mt-1 text-[12px] leading-relaxed text-slate-300">
                          {item.why_it_matters || 'This deterministic rule match warrants analyst verification.'}
                        </p>
                      </div>
                    </div>

                    {/* Structured Key Facts */}
                    <dl className="grid grid-cols-1 gap-2 rounded border border-[#232836] bg-[#0f1218]/60 p-2.5 text-[11.5px] sm:grid-cols-2 lg:grid-cols-4">
                      <div>
                        <dt className="text-[10px] uppercase tracking-wider text-slate-500">Affected system</dt>
                        <dd className="mt-0.5 text-slate-200">
                          Host: <span className="font-medium">{affectedHost}</span>
                          {affectedUser && <div className="text-slate-400">User: {affectedUser}</div>}
                          {affectedProcess && (
                            <div className="truncate font-mono text-[10.5px] text-slate-400" title={affectedProcess}>
                              Process: {affectedProcess}
                            </div>
                          )}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[10px] uppercase tracking-wider text-slate-500">Confidence</dt>
                        <dd className="mt-0.5 text-slate-200">
                          <span className="font-semibold">{Math.round(item.finding.confidence * 100)}%</span>
                          <div className="mt-0.5 text-[10.5px] leading-snug text-slate-400">
                            {item.confidence_explanation || 'Deterministic rule match on stored telemetry.'}
                          </div>
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[10px] uppercase tracking-wider text-slate-500">When observed</dt>
                        <dd className="mt-0.5 tabular text-[11px] text-slate-300">
                          <div>First: {fmtTimeShort(item.finding.first_seen_utc)}</div>
                          <div>Last: {fmtTimeShort(item.finding.last_seen_utc)}</div>
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[10px] uppercase tracking-wider text-slate-500">Recommended next step</dt>
                        <dd className="mt-0.5 text-[11px] leading-snug text-emerald-200/90">
                          {item.recommended_next_step || item.recommendations[0] || 'Inspect the cited event records.'}
                        </dd>
                      </div>
                    </dl>

                    {/* MITRE & Quick Evidence Links + Actions */}
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {mitreList.map((tech) => (
                          <code
                            key={tech}
                            className="rounded border border-[#30364a] bg-[#161a24] px-1.5 py-0.5 text-[10px] text-[#aaa0fb]"
                          >
                            {tech}
                          </code>
                        ))}
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedEvidence((prev) => ({
                              ...prev,
                              [item.finding.alert_uid]: !isOpen,
                            }))
                          }
                          aria-expanded={isOpen}
                          className="inline-flex items-center gap-1 rounded border border-[#3d366d] bg-[#1c1836] px-2.5 py-1 text-[11px] font-medium text-[#d0c9ff] hover:bg-[#27214a]"
                        >
                          {isOpen ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                          {isOpen ? 'Hide Technical Evidence' : `Read More / View Evidence (${item.evidence.length})`}
                        </button>
                        <Link
                          to={`/attack-graph`}
                          className="inline-flex items-center gap-1 rounded border border-[#2a3040] bg-[#171b24] px-2 py-1 text-[10.5px] text-slate-300 hover:border-[#7c6cf6]"
                        >
                          View in Attack Graph <ExternalLink size={10} />
                        </Link>
                      </div>

                      <div className="flex flex-wrap gap-1.5">
                        {(item.status === 'new'
                          ? [
                              ['acknowledged', 'Acknowledge'],
                              ['investigating', 'Investigate'],
                            ]
                          : item.status === 'resolved'
                            ? [['new', 'Reopen']]
                            : [
                                ['resolved', 'Resolve'],
                                ['new', 'Reopen'],
                              ]
                        ).map(([next, label]) => (
                          <button
                            key={next}
                            onClick={() =>
                              void changeStatus(item, next as 'acknowledged' | 'investigating' | 'resolved' | 'new')
                            }
                            className="rounded border border-[#30364a] px-2.5 py-1 text-[10.5px] text-slate-300 hover:border-[#7769d6] hover:text-white"
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                    </div>

                    {/* Expandable Technical Evidence */}
                    {isOpen && (
                      <div className="space-y-3 rounded border border-[#252b39] bg-[#0d1015] p-3 text-[11px]">
                        <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
                          <div>
                            <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                              Detection Rule &amp; Correlation
                            </div>
                            <div className="mt-1 text-slate-300">Rule ID: <code className="text-[#aaa0fb]">{item.finding.rule_id}</code></div>
                            <div className="text-slate-400">
                              Type: {item.finding.correlation ? 'Multi-event correlation' : 'Single-event Sigma rule'}
                            </div>
                            {(item.correlation_refs?.length ?? 0) > 0 && (
                              <div className="text-slate-400">Refs: {item.correlation_refs!.join(', ')}</div>
                            )}
                          </div>
                          <div>
                            <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                              Analyst Recommendations
                            </div>
                            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-slate-300">
                              {item.recommendations.map((rec) => (
                                <li key={rec}>{rec}</li>
                              ))}
                            </ul>
                          </div>
                          <div>
                            <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                              Related Findings ({item.related_finding_uids?.length ?? 0})
                            </div>
                            {item.related_finding_uids?.length ? (
                              <ul className="mt-1 space-y-0.5 font-mono text-[10px]">
                                {item.related_finding_uids.map((relUid) => (
                                  <li key={relUid}>
                                    <a href={`#${relUid}`} className="text-[#aaa0fb] hover:underline">
                                      {relUid}
                                    </a>
                                  </li>
                                ))}
                              </ul>
                            ) : (
                              <div className="mt-1 text-slate-500">No overlapping findings in this window.</div>
                            )}
                          </div>
                        </div>

                        <div>
                          <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                            Supporting Event Records ({item.evidence.length})
                          </div>
                          <div className="space-y-2">
                            {item.evidence.map((ev) => {
                              const rawEvent = rawEventsByUid[ev.event_uid]
                              const loadingRaw = Boolean(loadingRawUid[ev.event_uid])
                              return (
                                <div key={ev.event_uid} className="rounded border border-[#232836] bg-[#12151c] p-2.5">
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <div className="flex flex-wrap items-center gap-2">
                                      <span className="font-mono text-[#aaa0fb]">EID {ev.event_id}</span>
                                      <span className="text-slate-200">{ev.provider ?? 'Unknown provider'}</span>
                                      <span className="text-slate-400">· {ev.channel}</span>
                                      {ev.record_id != null && (
                                        <span className="font-mono text-slate-400">· Record {ev.record_id}</span>
                                      )}
                                      <span className="tabular text-slate-500">· {fmtUtc(ev.event_time_utc)}</span>
                                    </div>
                                    <div className="flex items-center gap-2">
                                      <button
                                        type="button"
                                        onClick={() => void loadFullEvent(ev.event_uid)}
                                        className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-0.5 text-[10px] text-slate-300 hover:border-[#7c6cf6]"
                                      >
                                        {loadingRaw ? (
                                          <span className="inline-flex items-center gap-1">
                                            <Loader2 size={10} className="animate-spin" /> Loading…
                                          </span>
                                        ) : rawEvent ? (
                                          'Raw event loaded'
                                        ) : (
                                          'Inspect full event'
                                        )}
                                      </button>
                                      <Link
                                        to={`/investigation?event_uid=${encodeURIComponent(ev.event_uid)}`}
                                        className="font-mono text-[10px] text-[#aaa0fb] hover:underline"
                                      >
                                        Pivot →
                                      </Link>
                                    </div>
                                  </div>

                                  {ev.short_description && (
                                    <div className="mt-1 text-slate-300">{ev.short_description}</div>
                                  )}

                                  <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[10.5px] text-slate-400">
                                    <span>UID: <code className="text-slate-300">{ev.event_uid}</code></span>
                                    {ev.user && <span>User: <strong className="text-slate-200">{ev.user}</strong></span>}
                                    {ev.process && <span>Process: <code className="text-slate-200">{ev.process}</code></span>}
                                    {ev.parent_process && <span>Parent: <code className="text-slate-300">{ev.parent_process}</code></span>}
                                    {ev.network_summary && <span>Network: <code className="text-slate-200">{ev.network_summary}</code></span>}
                                    {ev.domain && <span>Domain: <code className="text-slate-200">{ev.domain}</code></span>}
                                    {ev.file_path && <span>File: <code className="text-slate-300">{ev.file_path}</code></span>}
                                  </div>

                                  {ev.command_line && (
                                    <div className="mt-1 rounded bg-[#0d1015] px-2 py-1 font-mono text-[10px] text-amber-200">
                                      CommandLine: {ev.command_line}
                                    </div>
                                  )}

                                  {rawEvent && (
                                    <div className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2">
                                      <pre className="max-h-40 overflow-auto rounded border border-[#232836] bg-[#0d1015] p-2 font-mono text-[10px] text-slate-300">
                                        {JSON.stringify(rawEvent.data, null, 2)}
                                      </pre>
                                      <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded border border-[#232836] bg-[#0d1015] p-2 font-mono text-[10px] text-slate-400">
                                        {rawEvent.raw}
                                      </pre>
                                    </div>
                                  )}
                                </div>
                              )
                            })}
                          </div>
                        </div>
                      </div>
                    )}
                  </article>
                )
              })}
            </div>
          )}

          {findings.data?.next_cursor && (
            <div className="border-t border-[#232836] p-3 text-center">
              <button
                onClick={() => void loadMore()}
                className="rounded border border-[#30364a] px-3 py-1.5 text-[11px] text-slate-300 hover:border-[#7769d6]"
              >
                Load more findings
              </button>
            </div>
          )}
          {findings.data && (
            <footer className="border-t border-[#232836] px-3 py-2 text-[10px] text-slate-600">
              Evaluated {findings.data.evaluation.evaluated_events.toLocaleString()} of{' '}
              {findings.data.evaluation.total_eligible_events.toLocaleString()} events ·{' '}
              {findings.data.evaluation.rules_executed} rules executed ·{' '}
              {findings.data.evaluation.evaluation_latency_ms.toFixed(0)} ms
            </footer>
          )}
        </Panel>
      </PageBody>
    </>
  )
}

function Coverage({ label, value, warning = false }: { label: string; value: string; warning?: boolean }) {
  return (
    <div>
      <div className="text-slate-500">{label}</div>
      <div className={warning ? 'font-medium text-amber-300' : 'font-medium text-slate-200'}>{value}</div>
    </div>
  )
}
