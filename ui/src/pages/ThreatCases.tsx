import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { RefreshCw, Shield } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { SmartFilterBar, type SmartFilterValues } from '../components/SmartFilterBar'
import { EmptyState, ErrorState, LoadingState, Panel, SeverityBadge, StatusBadge } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import type { ThreatCaseItem } from '../lib/types'
import { fmtTimeShort } from '../lib/format'

export default function ThreatCases() {
  const [smartFilters, setSmartFilters] = useState<SmartFilterValues>({
    rawQuery: '',
    windowMinutes: 10080,
  })
  const [notes, setNotes] = useState<Record<string, string>>({})

  const windowMinutes = smartFilters.windowMinutes ?? 10080
  const searchTerm = smartFilters.search || smartFilters.case_id || smartFilters.user || ''

  const cases = useApi(
    () =>
      api.cases(windowMinutes, {
        severities: smartFilters.severities?.join(','),
        statuses: smartFilters.statuses?.join(','),
        host: smartFilters.host || smartFilters.host_contains,
        mitre: smartFilters.mitre,
        start_time: smartFilters.start_time,
        end_time: smartFilters.end_time,
        search: searchTerm || undefined,
      }),
    [
      windowMinutes,
      smartFilters.severities?.join(','),
      smartFilters.statuses?.join(','),
      smartFilters.host,
      smartFilters.host_contains,
      smartFilters.mitre,
      smartFilters.start_time,
      smartFilters.end_time,
      searchTerm,
    ],
    15000,
  )

  useEffect(() => {
    const stream = new EventSource(api.streamUrl())
    stream.addEventListener('event', () => void cases.refresh(true))
    return () => stream.close()
  }, [cases.refresh])

  async function change(item: ThreatCaseItem, status: ThreatCaseItem['status']) {
    try {
      await api.setCaseStatus(item.case_id, status, notes[item.case_id]?.trim() || undefined)
      setNotes((current) => ({ ...current, [item.case_id]: '' }))
      await cases.refresh(true)
    } catch {
      await cases.refresh(true)
    }
  }

  const hasFilters = Boolean(
    smartFilters.rawQuery ||
      smartFilters.severities?.length ||
      smartFilters.statuses?.length ||
      smartFilters.host ||
      smartFilters.mitre,
  )

  return (
    <>
      <PageHeader
        title="Threat Cases"
        subtitle="Persistent investigations grouped from qualifying evidence-backed alerts"
        actions={
          <button
            onClick={() => void cases.refresh()}
            aria-label="Refresh threat cases"
            className="rounded border border-[#2a3040] p-1.5 text-slate-400 hover:text-white"
          >
            <RefreshCw size={13} />
          </button>
        }
      />
      <PageBody>
        <Panel title={`Threat cases · ${cases.data?.length ?? 0}`} dense>
          <SmartFilterBar
            module="cases"
            placeholder='Filter cases (e.g. "Show active threat cases", severity:high, host:win11, T1053.005)…'
            values={smartFilters}
            onChange={setSmartFilters}
            onClearAll={() => setSmartFilters({ rawQuery: '', windowMinutes: 10080 })}
            severityOptions={[
              { value: 'critical', label: 'Critical' },
              { value: 'high', label: 'High' },
              { value: 'medium', label: 'Medium' },
              { value: 'low', label: 'Low' },
            ]}
            statusOptions={[
              { value: 'open', label: 'Open' },
              { value: 'investigating', label: 'Investigating' },
              { value: 'contained', label: 'Contained' },
              { value: 'resolved', label: 'Resolved' },
              { value: 'closed', label: 'Closed' },
            ]}
          />

          {cases.loading && !cases.data ? (
            <LoadingState label="Loading threat case records…" />
          ) : cases.error ? (
            <ErrorState error={cases.error} onRetry={() => void cases.refresh()} />
          ) : !cases.data?.length ? (
            <EmptyState
              title={hasFilters ? 'No matching threat cases found for these filters.' : 'No qualifying cases'}
              message={
                hasFilters
                  ? 'Adjust or clear your filters to view other persisted threat cases.'
                  : 'A case is created when a high-severity or correlated deterministic finding is observed. Acknowledging an alert does not resolve its case.'
              }
              icon={<Shield size={28} />}
            />
          ) : (
            <div className="divide-y divide-[#1c212c]">
              {cases.data.map((item) => (
                <article key={item.case_id} className="space-y-2 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-medium text-slate-200">{item.classification}</div>
                      <code className="text-[10px] text-slate-600">{item.case_id}</code>
                    </div>
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={item.severity} />
                      <StatusBadge status={item.status} />
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-3 text-[10.5px] text-slate-500">
                    <span>Host {item.host}</span>
                    <span>
                      {fmtTimeShort(item.first_seen_utc)} – {fmtTimeShort(item.last_seen_utc)}
                    </span>
                    <span>{Math.round(item.confidence * 100)}% confidence</span>
                    <span>{item.alert_ids.length} related alerts</span>
                    <span>{item.evidence_event_uids.length} evidence events</span>
                  </div>
                  {item.mitre.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {item.mitre.map((mapping) => (
                        <code
                          key={mapping}
                          className="rounded border border-[#30364a] px-1.5 py-0.5 text-[10px] text-[#aaa0fb]"
                        >
                          {mapping}
                        </code>
                      ))}
                    </div>
                  )}
                  <details className="text-[11px] text-slate-400">
                    <summary className="cursor-pointer">Case evidence and related alerts</summary>
                    <ul className="mt-1 space-y-1 pl-4">
                      {item.evidence_event_uids.map((uid) => (
                        <li key={uid}>
                          <Link
                            to={`/investigation?event_uid=${encodeURIComponent(uid)}`}
                            className="font-mono text-[#aaa0fb] hover:underline"
                          >
                            Event {uid}
                          </Link>
                        </li>
                      ))}
                      {item.alert_ids.map((id) => (
                        <li key={id}>
                          <Link to="/alerts" className="font-mono text-amber-300 hover:underline">
                            Alert {id}
                          </Link>
                        </li>
                      ))}
                    </ul>
                  </details>
                  {item.notes.map((note, index) => (
                    <div key={`${note.at_utc}-${index}`} className="rounded bg-[#0d1015] p-2 text-[11px] text-slate-400">
                      {note.at_utc} · {note.actor}: {note.text}
                    </div>
                  ))}
                  <div className="flex flex-wrap gap-2">
                    <input
                      aria-label={`Investigation note for ${item.case_id}`}
                      value={notes[item.case_id] ?? ''}
                      onChange={(event) =>
                        setNotes((current) => ({ ...current, [item.case_id]: event.target.value }))
                      }
                      maxLength={2000}
                      placeholder="Add investigation note"
                      className="min-w-48 flex-1 rounded border border-[#30364a] bg-[#0d1015] px-2 py-1.5 text-[11px] text-slate-200"
                    />
                    {(['investigating', 'contained', 'resolved', 'closed'] as const)
                      .filter((status) => status !== item.status)
                      .map((status) => (
                        <button
                          key={status}
                          onClick={() => void change(item, status)}
                          className="rounded border border-[#30364a] px-2 py-1 text-[10px] capitalize text-slate-400 hover:border-[#7769d6] hover:text-slate-200"
                        >
                          {status === 'resolved' ? 'Resolve' : status}
                        </button>
                      ))}
                    {item.status !== 'open' && (
                      <button
                        onClick={() => void change(item, 'open')}
                        className="rounded border border-[#30364a] px-2 py-1 text-[10px] text-slate-400 hover:text-slate-200"
                      >
                        Reopen
                      </button>
                    )}
                  </div>
                  <details className="text-[10px] text-slate-600">
                    <summary className="cursor-pointer">Audit history ({item.history.length})</summary>
                    <ul className="mt-1 pl-4">
                      {item.history.map((entry, index) => (
                        <li key={`${entry.at_utc}-${index}`}>
                          {entry.at_utc} · {entry.actor} · {entry.status}
                        </li>
                      ))}
                    </ul>
                  </details>
                </article>
              ))}
            </div>
          )}
        </Panel>
      </PageBody>
    </>
  )
}
