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
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { PageBody, PageHeader } from '../components/PageHeader'
import { EmptyState, ErrorState, LoadingState, Panel, StatCard } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import type { CollectorStatus, EventSummaryResponse, HealthResponse } from '../lib/types'
import { fmtNum, fmtRelative, fmtTimeShort } from '../lib/format'

export default function Overview() {
  const health = useApi<HealthResponse>(() => api.health(), [])
  const collectors = useApi<CollectorStatus[]>(() => api.listCollectors(), [], 15000)
  const summary = useApi<EventSummaryResponse>(() => api.eventsSummary(15), [], 15000)

  const endpointCount = collectors.data?.length ?? 0
  const onlineCount =
    collectors.data?.filter((c) => c.status === 'healthy' || c.status === 'online').length ?? 0
  const notices = collectors.data?.flatMap((c) => c.recent_notices) ?? []

  const volumeSeries =
    summary.data?.hourly_volume.map((b) => ({
      hour: fmtTimeShort(b.bucket_utc),
      events: b.count,
    })) ?? []

  const channelSeries =
    summary.data?.channels.map((c) => ({
      channel: c.channel.replace('Microsoft-Windows-', ''),
      count: c.count,
    })) ?? []

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle="SOC Prime — evidence-first Windows security monitoring"
      />
      <PageBody>
        <div className="mb-4 grid grid-cols-3 gap-3 xl:grid-cols-6">
          <StatCard
            label="Total events"
            value={summary.data ? fmtNum(summary.data.total_events) : '—'}
            sub={
              summary.data?.latest_ingested_at_utc
                ? `Last event ${fmtRelative(summary.data.latest_ingested_at_utc)}`
                : 'No events ingested yet'
            }
            icon={<Database size={14} />}
          />
          <StatCard
            label="Events (last 15m)"
            value={summary.data ? fmtNum(summary.data.recent_15m_events) : '—'}
            sub={
              summary.data ? `${fmtNum(summary.data.recent_1h_events)} in last 1h` : 'Loading…'
            }
            icon={<Activity size={14} />}
          />
          <StatCard
            label="Active alerts"
            value="—"
            sub="Detection engine (P4) pending"
            icon={<BellRing size={14} />}
          />
          <StatCard
            label="Quarantined"
            value={summary.data ? fmtNum(summary.data.quarantined_count) : '—'}
            sub="Invalid XML envelopes"
            icon={<ShieldAlert size={14} />}
            tone={(summary.data?.quarantined_count ?? 0) > 0 ? 'crit' : 'default'}
          />
          <StatCard
            label="Open cases"
            value="—"
            sub="Case engine (P5) pending"
            icon={<Shield size={14} />}
          />
          <StatCard
            label="Endpoints monitored"
            value={health.data ? endpointCount : '—'}
            sub={
              endpointCount > 0
                ? `${onlineCount} online · ${endpointCount - onlineCount} offline`
                : 'No collectors registered'
            }
            icon={<MonitorSmartphone size={14} />}
            tone={onlineCount > 0 ? 'ok' : 'default'}
          />
        </div>

        <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
          {/* Events over time — REAL hourly buckets */}
          <Panel
            title="Event volume over time (24h UTC)"
            className="xl:col-span-2"
            dense
            actions={
              <Link to="/monitoring" className="text-[11px] text-[#9d8ffb] hover:underline">
                Live Stream →
              </Link>
            }
          >
            {volumeSeries.length === 0 ? (
              <EmptyState
                title="No event trend data yet"
                message="Install and start SOC-Prime-Windows-Sensor on your Windows 10 VM. Hourly buckets populate automatically as genuine Windows events arrive."
                icon={<Activity size={26} />}
              />
            ) : (
              <div className="h-52 w-full px-2 py-2">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={volumeSeries}>
                    <CartesianGrid stroke="#1e2432" strokeDasharray="3 3" />
                    <XAxis dataKey="hour" stroke="#64748b" fontSize={10} />
                    <YAxis stroke="#64748b" fontSize={10} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#12151c',
                        border: '1px solid #232836',
                        fontSize: '11px',
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="events"
                      stroke="#8b7cf8"
                      fill="#7c6cf6"
                      fillOpacity={0.22}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </Panel>

          {/* Events by channel — REAL telemetry */}
          <Panel title="Events by Windows channel" dense>
            {channelSeries.length === 0 ? (
              <EmptyState
                title="No channel telemetry yet"
                message="Channel distribution renders from real stored events in SQLite."
                icon={<Database size={26} />}
              />
            ) : (
              <div className="h-52 w-full px-2 py-2">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={channelSeries} layout="vertical" margin={{ left: 10 }}>
                    <CartesianGrid stroke="#1e2432" strokeDasharray="3 3" />
                    <XAxis type="number" stroke="#64748b" fontSize={10} allowDecimals={false} />
                    <YAxis type="category" dataKey="channel" stroke="#94a3b8" fontSize={10} width={115} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#12151c',
                        border: '1px solid #232836',
                        fontSize: '11px',
                      }}
                    />
                    <Bar dataKey="count" fill="#7c6cf6" radius={[0, 3, 3, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </Panel>

          {/* Collector / endpoint status — REAL backend data */}
          <Panel
            title="Endpoint & collector health"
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
            ) : (collectors.data?.length ?? 0) === 0 ? (
              <EmptyState
                title="No Windows collectors registered"
                message="Run INSTALL-AND-START.bat from SOC-Prime-Windows-Sensor.zip on the Windows VM to register the endpoint."
                icon={<MonitorSmartphone size={26} />}
              />
            ) : (
              <ul className="divide-y divide-[#232836]">
                {collectors.data!.map((c) => (
                  <li key={c.collector_id} className="flex items-center justify-between px-3 py-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`inline-block h-2 w-2 rounded-full ${
                            c.status === 'healthy'
                              ? 'bg-green-400'
                              : c.status === 'offline'
                                ? 'bg-red-400'
                                : 'bg-yellow-400'
                          }`}
                        />
                        <span className="text-[12.5px] font-medium text-slate-200">{c.host}</span>
                      </div>
                      <div className="mt-0.5 pl-4 text-[11px] text-slate-500">
                        {c.collector_id} · lag {fmtNum(c.total_lag_events)} ev ·{' '}
                        {fmtRelative(c.last_seen_utc)}
                        {c.resource_usage?.working_set_mb != null &&
                          ` · ${c.resource_usage.working_set_mb} MB`}
                      </div>
                    </div>
                    <span className="text-[11px] uppercase text-slate-400">{c.status}</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          {/* Top active hosts — REAL backend data */}
          <Panel title="Active monitored hosts" dense>
            {(summary.data?.active_hosts.length ?? 0) === 0 ? (
              <EmptyState
                title="No host activity recorded"
                message="Event counts per Windows host appear once telemetry arrives."
              />
            ) : (
              <ul className="divide-y divide-[#232836]">
                {summary.data!.active_hosts.map((h) => (
                  <li key={h.host} className="flex items-center justify-between px-3 py-2 text-[12px]">
                    <span className="font-medium text-slate-200">{h.host}</span>
                    <span className="tabular font-mono text-slate-400">{fmtNum(h.count)} events</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          {/* Top observed Event IDs — REAL backend data */}
          <Panel title="Top observed Windows Event IDs" dense>
            {(summary.data?.top_event_ids.length ?? 0) === 0 ? (
              <EmptyState
                title="No events recorded"
                message="Most frequent Windows Event IDs from live channels appear here."
              />
            ) : (
              <ul className="divide-y divide-[#232836]">
                {summary.data!.top_event_ids.map((e) => (
                  <li
                    key={e.event_id}
                    className="flex items-center justify-between px-3 py-2 text-[12px]"
                  >
                    <span className="font-mono text-[#b3a7ff]">Event ID {e.event_id}</span>
                    <span className="tabular font-mono text-slate-400">{fmtNum(e.count)}</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          {/* Detection rules engine (honest pending state) */}
          <Panel title="Detection findings" dense>
            <EmptyState
              title="Detection engine (Phase P4) pending"
              message="Deterministic Sigma & stateful detection rules are scheduled for Phase P4. Raw/normalized events are actively collected and searchable in Live Monitoring."
              icon={<ScanSearch size={26} />}
            />
          </Panel>

          {/* Threat cases (honest pending state) */}
          <Panel
            title="Threat cases"
            actions={
              <Link to="/cases" className="text-[11px] text-[#9d8ffb] hover:underline">
                Cases →
              </Link>
            }
            dense
          >
            <EmptyState
              title="Case engine (Phase P5) pending"
              message="Threat cases correlate deterministic detection findings in Phase P5. No synthetic cases are shown."
              icon={<Shield size={26} />}
            />
          </Panel>

          {/* Collector notices — REAL backend data */}
          <Panel
            title="Collector notices (log clears / resets)"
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
                message="Checkpoint-reset and log-clear notices (Event ID 1102/104) reported by sensors appear here."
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
      </PageBody>
    </>
  )
}
