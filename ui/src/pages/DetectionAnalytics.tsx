import { useEffect, useMemo, useState } from 'react'
import { BarChart3, RefreshCw } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { SmartFilterBar, type SmartFilterValues } from '../components/SmartFilterBar'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'

export default function DetectionAnalytics() {
  const [smartFilters, setSmartFilters] = useState<SmartFilterValues>({
    rawQuery: '',
    windowMinutes: 60,
  })
  const windowMinutes = smartFilters.windowMinutes ?? 60
  const severity = smartFilters.severities?.[0]

  const result = useApi(
    () =>
      api.detectionAnalytics(windowMinutes, {
        host: smartFilters.host || smartFilters.host_contains,
        severity,
        rule_id: smartFilters.rule_id,
        mitre: smartFilters.mitre,
        start_time: smartFilters.start_time,
        end_time: smartFilters.end_time,
      }),
    [
      windowMinutes,
      smartFilters.host,
      smartFilters.host_contains,
      severity,
      smartFilters.rule_id,
      smartFilters.mitre,
      smartFilters.start_time,
      smartFilters.end_time,
    ],
    15000,
  )
  const data = result.data

  useEffect(() => {
    const stream = new EventSource(api.streamUrl())
    stream.addEventListener('event', () => void result.refresh(true))
    return () => stream.close()
  }, [result.refresh])

  const filteredRules = useMemo(() => {
    const all = data?.rules ?? []
    const needle = (smartFilters.search || smartFilters.rule_id || '').toLowerCase()
    if (!needle) return all
    return all.filter(
      (r) =>
        r.rule_id.toLowerCase().includes(needle) ||
        r.title.toLowerCase().includes(needle) ||
        r.type.toLowerCase().includes(needle),
    )
  }, [data?.rules, smartFilters.search, smartFilters.rule_id])

  return (
    <>
      <PageHeader
        title="Detection Analytics"
        subtitle="Measured from complete bounded event evaluation"
        actions={
          <button
            onClick={() => void result.refresh()}
            aria-label="Refresh analytics"
            className="rounded border border-[#2a3040] p-1.5 text-slate-400 hover:text-white"
            title="Refresh"
          >
            <RefreshCw size={13} />
          </button>
        }
      />
      <PageBody>
        <Panel title="Analytics filters" dense className="mb-3">
          <SmartFilterBar
            module="analytics"
            placeholder="Filter analytics by rule, severity, host, or MITRE technique (e.g. socp-log-cleared, T1059.001, severity:high)…"
            values={smartFilters}
            onChange={setSmartFilters}
            onClearAll={() => setSmartFilters({ rawQuery: '', windowMinutes: 60 })}
            severityOptions={[
              { value: 'critical', label: 'Critical' },
              { value: 'high', label: 'High' },
              { value: 'medium', label: 'Medium' },
              { value: 'low', label: 'Low' },
              { value: 'informational', label: 'Info' },
            ]}
          />
        </Panel>

        {result.loading && !data ? (
          <LoadingState label="Evaluating stored event evidence…" />
        ) : result.error ? (
          <ErrorState error={result.error} onRetry={() => void result.refresh()} />
        ) : (
          data && (
            <>
              <div className="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-3 xl:grid-cols-6">
                {[
                  ['Eligible events', data.evaluation.total_eligible_events],
                  ['Evaluated', data.evaluation.evaluated_events],
                  ['Skipped', data.evaluation.skipped_events],
                  ['Rules executed', `${data.evaluation.rules_executed}/${data.evaluation.rules_loaded}`],
                  ['Findings', data.evaluation.matches],
                  ['Evaluation time', `${data.evaluation.evaluation_latency_ms.toFixed(0)} ms`],
                ].map(([label, value]) => (
                  <div key={String(label)} className="rounded-md border border-[#232836] bg-[#12151c] p-3">
                    <div className="text-[10px] uppercase tracking-wider text-slate-500">{label}</div>
                    <div className="mt-1 text-xl font-semibold tabular text-slate-100">{value}</div>
                  </div>
                ))}
              </div>
              <div
                className="mb-3 rounded border px-3 py-2 text-[11px]"
                style={{
                  borderColor: data.evaluation.execution_status === 'complete' ? '#285b43' : '#8a5c22',
                  color: data.evaluation.execution_status === 'complete' ? '#86efac' : '#fcd34d',
                }}
              >
                {data.evaluation.execution_status === 'complete'
                  ? 'Evaluation completed'
                  : `Evaluation incomplete: ${data.evaluation.skipped_events.toLocaleString()} of ${data.evaluation.total_eligible_events.toLocaleString()} eligible events were not evaluated`}
                . No rule match is not a safety assessment.
                {data.evaluation.channels_without_events.length > 0 && (
                  <div className="mt-1 text-amber-200">
                    Configured channels with no events in window (availability unknown):{' '}
                    {data.evaluation.channels_without_events.join(', ')}
                  </div>
                )}
                {data.evaluation.unavailable_channels.length > 0 && (
                  <div className="mt-1 text-red-300">
                    Collector-reported unavailable channels: {data.evaluation.unavailable_channels.join(', ')}
                  </div>
                )}
              </div>
              <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
                <Panel title="Findings by severity" dense>
                  {data.evaluation.matches ? (
                    <div className="space-y-2 p-3">
                      {['critical', 'high', 'medium', 'low', 'informational'].map((sev) => {
                        const count = data.severity_counts[sev] ?? 0
                        const total = data.evaluation.matches
                        return (
                          <div key={sev} className="flex items-center gap-3 text-[12px]">
                            <span className="w-24 capitalize text-slate-400">{sev}</span>
                            <div className="h-2 flex-1 rounded bg-[#1c212c]">
                              <div
                                className="h-2 rounded bg-[#8c7cf7]"
                                style={{ width: `${(count / total) * 100}%` }}
                              />
                            </div>
                            <span className="w-8 text-right tabular text-slate-300">{count}</span>
                          </div>
                        )
                      })}
                    </div>
                  ) : (
                    <EmptyState
                      title={
                        data.evaluation.applicable_rules_count
                          ? 'No rule matches'
                          : 'No applicable rules for observed event types'
                      }
                      message={`${data.evaluation.rules_executed} rules executed; ${data.evaluation.applicable_rules_count} applied to these event types. No rule match is not a safety assessment.`}
                      icon={<BarChart3 size={24} />}
                    />
                  )}
                </Panel>
                <Panel title="Matches by deterministic rule" dense>
                  {Object.keys(data.rule_matches).length ? (
                    <div className="divide-y divide-[#1c212c]">
                      {Object.entries(data.rule_matches).map(([rule, count]) => (
                        <div key={rule} className="flex justify-between px-3 py-2 text-[12px]">
                          <code className="text-[#aaa0fb]">{rule}</code>
                          <span className="tabular text-slate-300">{count}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <EmptyState
                      title="No matched rules"
                      message={`${data.evaluation.rules_executed} rules executed; none matched the eligible events.`}
                    />
                  )}
                </Panel>
                <Panel title={`Checked-in rules · ${filteredRules.length}`} dense>
                  <div className="divide-y divide-[#1c212c]">
                    {filteredRules.map((rule) => (
                      <div key={rule.rule_id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[11px]">
                        <span className="text-slate-300">{rule.title}</span>
                        <code className="text-[#aaa0fb]">{rule.rule_id}</code>
                        <span className="text-slate-600">{rule.type}</span>
                      </div>
                    ))}
                  </div>
                </Panel>
                <Panel title="Alert and case lifecycle" dense>
                  <div className="grid grid-cols-2 gap-3 p-3 text-[11px]">
                    <div>
                      <h3 className="mb-1 text-slate-500">Alerts by status</h3>
                      {Object.entries(data.alert_counts_by_status).map(([key, value]) => (
                        <div key={key} className="flex justify-between text-slate-300">
                          <span className="capitalize">{key}</span>
                          <span className="tabular">{value}</span>
                        </div>
                      ))}
                    </div>
                    <div>
                      <h3 className="mb-1 text-slate-500">Cases by status</h3>
                      {Object.entries(data.case_counts_by_status).map(([key, value]) => (
                        <div key={key} className="flex justify-between text-slate-300">
                          <span className="capitalize">{key}</span>
                          <span className="tabular">{value}</span>
                        </div>
                      ))}
                    </div>
                    <div className="col-span-2 border-t border-[#232836] pt-2">
                      <h3 className="mb-1 text-slate-500">Analyst alert verdicts</h3>
                      <div className="flex flex-wrap gap-3 text-slate-300">
                        {Object.entries(data.alert_feedback_counts).map(([key, value]) => (
                          <span key={key}>
                            {key.replaceAll('_', ' ')}: <span className="tabular">{value}</span>
                          </span>
                        ))}
                      </div>
                    </div>
                    <p className="col-span-2 text-slate-600">
                      Feedback tracking: {data.false_positive_feedback.replaceAll('_', ' ')}.
                    </p>
                  </div>
                </Panel>
                <Panel title="Hourly alert and case trends" dense>
                  {data.alert_case_trends.length ? (
                    <div className="divide-y divide-[#1c212c]">
                      {data.alert_case_trends.map((bucket) => (
                        <div key={bucket.bucket_utc} className="flex justify-between px-3 py-2 text-[10px] text-slate-400">
                          <span>{bucket.bucket_utc}</span>
                          <span>
                            {bucket.alerts} alerts · {bucket.cases} cases
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <EmptyState
                      title="No alert or case activity"
                      message="No persisted alerts or cases were updated in this time window."
                    />
                  )}
                </Panel>
                <Panel title="Telemetry and collector coverage" dense>
                  <div className="space-y-2 p-3 text-[11px] text-slate-400">
                    <div>Observed channels: {data.evaluation.observed_channels.join(', ') || 'none'}</div>
                    <div>Collector configured channels: {data.evaluation.configured_channels.join(', ') || 'not reported'}</div>
                    <div>Correlated findings: {data.correlated_findings}</div>
                    <div>Processing throughput: {data.events_per_second.toLocaleString()} events/sec</div>
                    <div>
                      Collectors:{' '}
                      {data.evaluation.collector_statuses
                        .map((collector) => `${collector.host} ${collector.status} · lag ${collector.lag_events}`)
                        .join(' | ') || 'none registered'}
                    </div>
                  </div>
                </Panel>
              </div>
            </>
          )
        )}
      </PageBody>
    </>
  )
}
