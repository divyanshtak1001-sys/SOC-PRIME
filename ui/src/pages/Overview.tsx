import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Activity,
  BellRing,
  Database,
  HardDrive,
  MonitorSmartphone,
  ScanSearch,
  Shield,
  ShieldAlert,
} from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { SmartFilterBar, type SmartFilterValues } from '../components/SmartFilterBar'
import { EmptyState, ErrorState, LoadingState, Panel, StatCard } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import type { CollectorStatus, DetectionFinding, HealthResponse } from '../lib/types'
import { fmtNum, fmtRelative, fmtTimeShort } from '../lib/format'

const SEVERITY_COLORS = ['#ef4444', '#f97316', '#eab308', '#3b82f6', '#64748b']

export default function Overview() {
  const [smartFilters, setSmartFilters] = useState<SmartFilterValues>({
    rawQuery: '',
    windowMinutes: 60,
  })
  const windowMinutes = smartFilters.windowMinutes ?? 60

  const health = useApi<HealthResponse>(() => api.health(), [])
  const collectors = useApi<CollectorStatus[]>(() => api.listCollectors(), [], 20000)
  const eventSummary = useApi(() => api.eventsSummary(windowMinutes), [windowMinutes], 15000)
  const detections = useApi<DetectionFinding[]>(() => api.detections(windowMinutes), [windowMinutes], 15000)
  const cases = useApi(() => api.cases(1440), [], 15000)

  const filteredDetections = useMemo(() => {
    const items = detections.data ?? []
    const needle = (smartFilters.search || smartFilters.rule_id || smartFilters.process || smartFilters.user || '').toLowerCase()
    const hostNeedle = (smartFilters.host || smartFilters.host_contains || '').toLowerCase()
    const sevs = smartFilters.severities ?? []
    return items.filter((d) => {
      if (sevs.length && !sevs.includes(d.severity.toLowerCase())) return false
      if (hostNeedle && !d.host.toLowerCase().includes(hostNeedle)) return false
      if (needle && !`${d.title} ${d.rule_id} ${d.description} ${d.host} ${d.tags.join(' ')}`.toLowerCase().includes(needle)) {
        return false
      }
      return true
    })
  }, [detections.data, smartFilters])

  const filteredCases = useMemo(() => {
    const items = cases.data ?? []
    const needle = (smartFilters.search || smartFilters.case_id || '').toLowerCase()
    const hostNeedle = (smartFilters.host || smartFilters.host_contains || '').toLowerCase()
    const sevs = smartFilters.severities ?? []
    const statuses = smartFilters.statuses ?? []
    return items.filter((c) => {
      if (sevs.length && !sevs.includes(c.severity.toLowerCase())) return false
      if (statuses.length && !statuses.includes(c.status.toLowerCase())) return false
      if (hostNeedle && !c.host.toLowerCase().includes(hostNeedle)) return false
      if (needle && !`${c.case_id} ${c.classification} ${c.host}`.toLowerCase().includes(needle)) return false
      return true
    })
  }, [cases.data, smartFilters])

  const filteredCollectors = useMemo(() => {
    const items = collectors.data ?? []
    const hostNeedle = (smartFilters.host || smartFilters.host_contains || smartFilters.search || '').toLowerCase()
    if (!hostNeedle) return items
    return items.filter((c) => `${c.host} ${c.collector_id} ${c.status}`.toLowerCase().includes(hostNeedle))
  }, [collectors.data, smartFilters])

  const endpointCount = filteredCollectors.length
  const onlineCount = filteredCollectors.filter((c) => c.status === 'healthy' || c.status === 'online').length
  const notices = filteredCollectors.flatMap((c) => c.recent_notices)
  const hourlyPeak = Math.max(1, ...(eventSummary.data?.hourly_volume ?? []).map((item) => item.count))

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle="SOC Prime — evidence-first Windows security monitoring"
      />
      <PageBody>
        <Panel title="Quick security status filter" dense className="mb-3">
          <SmartFilterBar
            module="overview"
            placeholder='Search posture, events, alerts, hosts, or incidents (e.g. "Show today’s critical alerts", "active threat cases", host:win11)…'
            values={smartFilters}
            onChange={setSmartFilters}
            onClearAll={() => setSmartFilters({ rawQuery: '', windowMinutes: 60 })}
            severityOptions={[
              { value: 'critical', label: 'Critical' },
              { value: 'high', label: 'High' },
              { value: 'medium', label: 'Medium' },
              { value: 'low', label: 'Low' },
            ]}
            statusOptions={[
              { value: 'open', label: 'Open' },
              { value: 'investigating', label: 'Investigating' },
              { value: 'resolved', label: 'Resolved' },
            ]}
          />
        </Panel>

        <div className="mb-4 grid grid-cols-2 gap-2.5 sm:grid-cols-3 xl:grid-cols-6">
          <StatCard
            label="Total events"
            value={eventSummary.data ? fmtNum(eventSummary.data.total_events) : '—'}
            sub={
              eventSummary.data
                ? `${fmtNum(eventSummary.data.recent_15m_events)} in the last 15 minutes`
                : eventSummary.error
                  ? 'Event summary unavailable'
                  : 'Loading backend event count'
            }
            icon={<Database size={14} />}
          />
          <StatCard
            label="Events last hour"
            value={eventSummary.data ? fmtNum(eventSummary.data.recent_1h_events) : '—'}
            sub="Stored events in the last hour"
            icon={<Activity size={14} />}
          />
          <StatCard
            label="Detection findings"
            value={detections.data ? fmtNum(filteredDetections.length) : '—'}
            sub={detections.error ? 'Detection query unavailable' : `Deterministic matches · ${windowMinutes}m`}
            icon={<BellRing size={14} />}
          />
          <StatCard
            label="Critical findings"
            value={detections.data ? fmtNum(filteredDetections.filter((item) => item.severity === 'critical').length) : '—'}
            sub={detections.error ? 'Detection query unavailable' : `Deterministic matches · ${windowMinutes}m`}
            icon={<ShieldAlert size={14} />}
            tone="crit"
          />
          <StatCard
            label="Open cases"
            value={cases.data ? fmtNum(filteredCases.filter((item) => !['resolved', 'closed'].includes(item.status)).length) : '—'}
            sub={cases.error ? 'Case query unavailable' : cases.data ? `${filteredCases.length} cases in the selected window` : 'Loading evidence-backed cases'}
            icon={<Shield size={14} />}
          />
          <StatCard
            label="Endpoints monitored"
            value={health.data ? endpointCount : '—'}
            sub={
              collectors.error
                ? 'Collector status unavailable'
                : collectors.data && endpointCount > 0
                  ? `${onlineCount} online · ${endpointCount - onlineCount} offline`
                  : collectors.data
                    ? 'No matching collectors'
                    : 'Loading collector status'
            }
            icon={<MonitorSmartphone size={14} />}
            tone={onlineCount > 0 ? 'ok' : 'default'}
          />
        </div>

        <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
          {/* Events over time */}
          <Panel title="Events over time" className="xl:col-span-2" dense>
            {eventSummary.loading && !eventSummary.data ? (
              <LoadingState label="Loading real event summary…" />
            ) : eventSummary.error ? (
              <ErrorState error={eventSummary.error} onRetry={() => void eventSummary.refresh()} />
            ) : eventSummary.data?.hourly_volume.length ? (
              <div className="space-y-2 px-3 py-2">
                {eventSummary.data.hourly_volume.slice(-8).reverse().map((bucket) => {
                  const width = Math.max(2, (bucket.count / hourlyPeak) * 100)
                  return (
                    <div key={bucket.bucket_utc} className="flex items-center gap-2 text-[10.5px]">
                      <span className="w-16 shrink-0 text-slate-500">{fmtTimeShort(bucket.bucket_utc)}</span>
                      <div className="h-2 flex-1 rounded bg-[#1c212c]">
                        <div className="h-2 rounded bg-[#7c6cf6]" style={{ width: `${width}%` }} />
                      </div>
                      <span className="w-8 text-right tabular text-slate-300">{fmtNum(bucket.count)}</span>
                    </div>
                  )
                })}
              </div>
            ) : (
              <EmptyState
                title="No events recorded"
                message="The chart will populate from persisted event timestamps as the Windows collector sends real telemetry."
                icon={<Activity size={26} />}
              />
            )}
          </Panel>

          <Panel title="Detection findings by severity" dense>
            {detections.loading && !detections.data ? (
              <LoadingState label="Evaluating event rules…" />
            ) : detections.error ? (
              <ErrorState error={detections.error} onRetry={() => void detections.refresh()} />
            ) : !filteredDetections.length ? (
              <EmptyState
                title="No rule matches"
                message="No checked-in deterministic rule matched the evaluated stored events for these filters. This is not a safety assessment."
                icon={<ShieldAlert size={26} />}
              />
            ) : (
              <div className="space-y-2 p-3">
                {['critical', 'high', 'medium', 'low', 'informational'].map((severity, index) => {
                  const count = filteredDetections.filter((item) => item.severity === severity).length
                  return (
                    <div key={severity} className="flex items-center gap-2 text-[11px]">
                      <span className="w-20 capitalize text-slate-400">{severity}</span>
                      <div className="h-2 flex-1 rounded bg-[#1c212c]">
                        <div
                          className="h-2 rounded"
                          style={{
                            width: `${(count / filteredDetections.length) * 100}%`,
                            backgroundColor: SEVERITY_COLORS[index],
                          }}
                        />
                      </div>
                      <span className="w-6 text-right tabular text-slate-300">{count}</span>
                    </div>
                  )
                })}
              </div>
            )}
          </Panel>

          {/* Collector / endpoint status */}
          <Panel
            title="Endpoint & collector status"
            actions={
              <Link to="/monitoring" className="text-[11px] text-[#9d8ffb] hover:underline">
                Live Monitoring →
              </Link>
            }
            dense
          >
            {collectors.loading && !collectors.data ? (
              <LoadingState label="Loading collectors…" />
            ) : collectors.error ? (
              <ErrorState error={collectors.error} onRetry={() => void collectors.refresh()} />
            ) : filteredCollectors.length === 0 ? (
              <EmptyState
                title="No Windows collectors registered"
                message="No native Windows collector has sent a heartbeat matching these filters."
                icon={<MonitorSmartphone size={26} />}
              />
            ) : (
              <ul className="divide-y divide-[#232836]">
                {filteredCollectors.map((c) => (
                  <li key={c.collector_id} className="flex items-center justify-between px-3 py-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`inline-block h-2 w-2 rounded-full ${
                            c.status === 'healthy' ? 'bg-green-400' : c.status === 'offline' ? 'bg-red-400' : 'bg-yellow-400'
                          }`}
                        />
                        <span className="text-[12.5px] font-medium text-slate-200">{c.host}</span>
                      </div>
                      <div className="mt-0.5 pl-4 text-[11px] text-slate-500">
                        {c.collector_id} · lag {fmtNum(c.total_lag_events)} ev · {fmtRelative(c.last_seen_utc)}
                      </div>
                    </div>
                    <span className="text-[11px] uppercase text-slate-400">{c.status}</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title="Top suspicious users" dense>
            {detections.error ? (
              <ErrorState error={detections.error} onRetry={() => void detections.refresh()} />
            ) : !filteredDetections.length ? (
              <EmptyState title="No user-linked findings" message="No deterministic finding with a related user is available in this time window." />
            ) : (
              <ul className="divide-y divide-[#232836]">
                {Object.entries(
                  filteredDetections.reduce<Record<string, number>>((counts, finding) => {
                    const user = finding.description.match(/for ([^ ]+) within|for ([^ ]+) were followed/)?.slice(1).find(Boolean)
                    if (user) counts[user] = (counts[user] ?? 0) + 1
                    return counts
                  }, {}),
                )
                  .sort((a, b) => b[1] - a[1])
                  .slice(0, 6)
                  .map(([user, count]) => (
                    <li key={user} className="flex justify-between px-3 py-2 text-[11px]">
                      <span className="truncate text-slate-300">{user}</span>
                      <span className="text-slate-500">{count} finding(s)</span>
                    </li>
                  ))}
              </ul>
            )}
          </Panel>

          <Panel title="Top suspicious processes" dense>
            {detections.error ? (
              <ErrorState error={detections.error} onRetry={() => void detections.refresh()} />
            ) : !filteredDetections.length ? (
              <EmptyState title="No process-linked findings" message="No deterministic process-related finding is available in this time window." />
            ) : (
              <ul className="divide-y divide-[#232836]">
                {filteredDetections
                  .flatMap((finding) => {
                    const process = finding.description.match(/(?:process|image)[=: ]+([^ ,;]+)/i)?.[1]
                    return process ? [{ process, rule: finding.rule_id }] : []
                  })
                  .slice(0, 6)
                  .map((item, index) => (
                    <li key={`${item.rule}-${index}`} className="flex justify-between gap-2 px-3 py-2 text-[11px]">
                      <span className="truncate text-slate-300">{item.process}</span>
                      <span className="shrink-0 text-slate-500">{item.rule}</span>
                    </li>
                  ))}
              </ul>
            )}
          </Panel>

          <Panel title="Most targeted hosts" dense>
            {detections.error ? (
              <ErrorState error={detections.error} onRetry={() => void detections.refresh()} />
            ) : !filteredDetections.length ? (
              <EmptyState title="No finding-linked hosts" message="No deterministic findings identify a host in this time window." />
            ) : (
              <ul className="divide-y divide-[#232836]">
                {Object.entries(
                  filteredDetections.reduce<Record<string, number>>((counts, finding) => {
                    counts[finding.host] = (counts[finding.host] ?? 0) + 1
                    return counts
                  }, {}),
                )
                  .sort((a, b) => b[1] - a[1])
                  .slice(0, 6)
                  .map(([host, count]) => (
                    <li key={host} className="flex justify-between px-3 py-2 text-[11px]">
                      <span className="truncate text-slate-300">{host}</span>
                      <span className="text-slate-500">{count} finding(s)</span>
                    </li>
                  ))}
              </ul>
            )}
          </Panel>

          <Panel title="Recent detection activity" dense>
            {detections.loading && !detections.data ? (
              <LoadingState label="Evaluating stored events…" />
            ) : detections.error ? (
              <ErrorState error={detections.error} onRetry={() => void detections.refresh()} />
            ) : !filteredDetections.length ? (
              <EmptyState
                title="No detections"
                message="No checked-in rule matched the evaluated stored events for these filters."
                icon={<ScanSearch size={26} />}
              />
            ) : (
              <ul className="divide-y divide-[#232836]">
                {filteredDetections.slice(0, 8).map((item) => (
                  <li key={item.alert_uid} className="px-3 py-2">
                    <div className="flex justify-between gap-2 text-[11.5px]">
                      <span className="text-slate-200">{item.title}</span>
                      <span className="uppercase text-amber-300">{item.severity}</span>
                    </div>
                    <div className="mt-1 text-[10px] text-slate-500">
                      {item.host} · {item.rule_id} · {fmtTimeShort(item.last_seen_utc)} · {item.event_uids.length} evidence event(s)
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel
            title="Recent threat cases"
            actions={
              <Link to="/cases" className="text-[11px] text-[#9d8ffb] hover:underline">
                Threat Cases →
              </Link>
            }
            dense
          >
            {cases.loading && !cases.data ? (
              <LoadingState label="Loading threat cases…" />
            ) : cases.error ? (
              <ErrorState error={cases.error} onRetry={() => void cases.refresh()} />
            ) : !filteredCases.length ? (
              <EmptyState
                title="No threat cases in this window"
                message="No persisted cases matched the selected filters."
                icon={<Shield size={26} />}
              />
            ) : (
              <ul className="divide-y divide-[#232836]">
                {filteredCases.slice(0, 5).map((item) => (
                  <li key={item.case_id} className="flex justify-between gap-2 px-3 py-2 text-[11px]">
                    <span className="truncate text-slate-300">
                      {item.classification} · {item.host}
                    </span>
                    <span className="shrink-0 text-slate-500">
                      {item.severity} · {item.status}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel
            title="Collector notices (tamper signals)"
            className="xl:col-span-1"
            dense
            actions={
              <Link to="/monitoring" className="text-[11px] text-[#9d8ffb] hover:underline">
                Details →
              </Link>
            }
          >
            {notices.length === 0 ? (
              <EmptyState
                title="No tamper notices"
                message="Checkpoint-reset and log-clear notices (Event ID 1102/104) reported by collectors appear here. None received."
                icon={<HardDrive size={26} />}
              />
            ) : (
              <ul className="divide-y divide-[#232836]">
                {notices.slice(0, 8).map((n) => (
                  <li key={n.notice_uid} className="px-3 py-2">
                    <div className="flex items-center justify-between">
                      <span className="text-[12px] font-medium text-orange-300">{n.reason}</span>
                      <span className="text-[11px] text-slate-500">{fmtTimeShort(n.noticed_at_utc)}</span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500">
                      {n.collector_id} · {n.channel}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>

        <div className="mt-3 rounded-md border border-[#232836] bg-[#12151c] p-3">
          <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Data integrity statement
          </h3>
          <p className="text-[11.5px] leading-relaxed text-slate-500">
            Event counts and timestamps come from persisted backend events and the live event
            stream. Detection, alert, finding, and case sections remain empty until their
            deterministic detection and correlation engines produce verified matches; no results are
            simulated.
          </p>
        </div>
      </PageBody>
    </>
  )
}

export const severityChartColors = SEVERITY_COLORS
