import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { BellRing, RefreshCw } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { SmartFilterBar, type SmartFilterValues } from '../components/SmartFilterBar'
import { EmptyState, ErrorState, LoadingState, Panel, SeverityBadge, StatusBadge } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import type { AlertItem } from '../lib/types'
import { fmtTimeShort } from '../lib/format'

export default function Alerts() {
  const [smartFilters, setSmartFilters] = useState<SmartFilterValues>({
    rawQuery: '',
    windowMinutes: 1440,
  })
  const [verdictFilter, setVerdictFilter] = useState('')

  const windowMinutes = smartFilters.windowMinutes ?? 1440
  const searchTerm =
    smartFilters.search ||
    smartFilters.alert_uid ||
    smartFilters.user ||
    smartFilters.process ||
    smartFilters.ip ||
    ''

  const alerts = useApi(
    () =>
      api.alerts(windowMinutes, {
        severities: smartFilters.severities?.join(','),
        statuses: smartFilters.statuses?.join(','),
        host: smartFilters.host || smartFilters.host_contains,
        rule_id: smartFilters.rule_id,
        case_id: smartFilters.case_id,
        verdict: verdictFilter || undefined,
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
      smartFilters.rule_id,
      smartFilters.case_id,
      verdictFilter,
      smartFilters.mitre,
      smartFilters.start_time,
      smartFilters.end_time,
      searchTerm,
    ],
    15000,
  )

  const rows = alerts.data ?? []

  useEffect(() => {
    const stream = new EventSource(api.streamUrl())
    stream.addEventListener('event', () => void alerts.refresh(true))
    return () => stream.close()
  }, [alerts.refresh])

  async function update(alert: AlertItem, next: AlertItem['status']) {
    try {
      await api.setAlertStatus(alert.alert_uid, next)
      await alerts.refresh(true)
    } catch {
      await alerts.refresh(true)
    }
  }

  async function setVerdict(alert: AlertItem, verdict: AlertItem['verdict']) {
    try {
      await api.setAlertFeedback(alert.alert_uid, verdict)
      await alerts.refresh(true)
    } catch {
      await alerts.refresh(true)
    }
  }

  const hasFilters = Boolean(
    smartFilters.rawQuery ||
      smartFilters.severities?.length ||
      smartFilters.statuses?.length ||
      smartFilters.host ||
      smartFilters.case_id ||
      verdictFilter,
  )

  return (
    <>
      <PageHeader
        title="Alerts"
        subtitle="Persistent alert lifecycle from qualifying deterministic findings"
        actions={
          <button
            onClick={() => void alerts.refresh()}
            aria-label="Refresh alerts"
            className="rounded border border-[#2a3040] p-1.5 text-slate-400 hover:text-white"
          >
            <RefreshCw size={13} />
          </button>
        }
      />
      <PageBody>
        <Panel title={`Security alerts · ${rows.length}`} dense>
          <SmartFilterBar
            module="alerts"
            placeholder='Filter alerts (e.g. "Show today’s critical alerts", status:new, case-..., host:win11)…'
            values={smartFilters}
            onChange={setSmartFilters}
            onClearAll={() => {
              setSmartFilters({ rawQuery: '', windowMinutes: 1440 })
              setVerdictFilter('')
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
              <select
                aria-label="Analyst verdict filter"
                value={verdictFilter}
                onChange={(e) => setVerdictFilter(e.target.value)}
                className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-[11px] text-slate-300"
              >
                <option value="">Any verdict</option>
                <option value="unreviewed">Unreviewed</option>
                <option value="true_positive">Confirmed (True Positive)</option>
                <option value="false_positive">False Positive</option>
              </select>
            }
          />

          {alerts.loading && !alerts.data ? (
            <LoadingState label="Loading persisted alerts…" />
          ) : alerts.error ? (
            <ErrorState error={alerts.error} onRetry={() => void alerts.refresh()} />
          ) : rows.length === 0 ? (
            <EmptyState
              title={hasFilters ? 'No matching alerts found for these filters.' : 'No qualifying alerts'}
              message={
                hasFilters
                  ? 'Clear or adjust your filters to inspect other persisted alerts.'
                  : 'No deterministic rule or correlation produced an alert in this window. Ordinary Windows events are not promoted to alerts.'
              }
              icon={<BellRing size={28} />}
            />
          ) : (
            <div className="divide-y divide-[#1c212c]">
              {rows.map((alert) => (
                <article key={alert.alert_uid} className="space-y-2 px-3 py-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-medium text-slate-200">{alert.title}</div>
                      <code className="text-[10px] text-slate-600">{alert.alert_uid}</code>
                    </div>
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={alert.severity} />
                      <StatusBadge status={alert.status} />
                    </div>
                  </div>
                  <p className="text-[12px] text-slate-400">{alert.description}</p>
                  <div className="flex flex-wrap gap-3 text-[10.5px] text-slate-500">
                    <span>{alert.rule_id}</span>
                    <span>{alert.host}</span>
                    <span>
                      {fmtTimeShort(alert.first_seen_utc)} – {fmtTimeShort(alert.last_seen_utc)}
                    </span>
                    <span>{Math.round(alert.confidence * 100)}% confidence</span>
                    {alert.correlation && <span>Correlated</span>}
                    <Link to={`/findings#${encodeURIComponent(alert.alert_uid)}`} className="text-[#aaa0fb] hover:underline">
                      View Finding →
                    </Link>
                  </div>
                  <details className="text-[11px] text-slate-400">
                    <summary className="cursor-pointer">Evidence ({alert.event_uids.length})</summary>
                    <ul className="mt-1 space-y-1 pl-4">
                      {alert.event_uids.map((uid) => (
                        <li key={uid}>
                          <Link
                            className="font-mono text-[#aaa0fb] hover:underline"
                            to={`/investigation?event_uid=${encodeURIComponent(uid)}`}
                          >
                            {uid}
                          </Link>
                        </li>
                      ))}
                    </ul>
                  </details>
                  <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                    <span className="mr-1 text-slate-500">
                      Analyst verdict: {alert.verdict.replaceAll('_', ' ')}
                    </span>
                    {(['true_positive', 'false_positive', 'unreviewed'] as const).map((verdict) => (
                      <button
                        key={verdict}
                        disabled={alert.verdict === verdict}
                        onClick={() => void setVerdict(alert, verdict)}
                        className="rounded border border-[#30364a] px-2 py-1 text-slate-400 hover:border-[#7769d6] hover:text-slate-200 disabled:opacity-40"
                      >
                        {verdict === 'true_positive'
                          ? 'Confirm'
                          : verdict === 'false_positive'
                            ? 'False positive'
                            : 'Clear verdict'}
                      </button>
                    ))}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(alert.status === 'new'
                      ? [
                          ['acknowledged', 'Acknowledge'],
                          ['investigating', 'Investigate'],
                          ['escalated', 'Escalate'],
                        ]
                      : alert.status === 'resolved'
                        ? [['new', 'Reopen']]
                        : [
                            ['resolved', 'Resolve'],
                            ['new', 'Reopen'],
                          ]
                    ).map(([next, label]) => (
                      <button
                        key={next}
                        onClick={() => void update(alert, next as AlertItem['status'])}
                        className="rounded border border-[#30364a] px-2 py-1 text-[10px] text-slate-400 hover:border-[#7769d6] hover:text-slate-200"
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <details className="text-[10px] text-slate-600">
                    <summary className="cursor-pointer">
                      Status and verdict history ({alert.history.length})
                    </summary>
                    <ul className="mt-1 pl-4">
                      {alert.history.map((entry, index) => (
                        <li key={`${entry.at_utc}-${index}`}>
                          {entry.at_utc} · {entry.actor} · {entry.status ?? entry.verdict}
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
