import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Eye, Filter, MonitorSmartphone, Pause, Play, Radar, RefreshCw, Search, X } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/ui'
import { api, type EventQueryParams } from '../lib/api'
import { useApi } from '../lib/hooks'
import type {
  CollectorStatus,
  EventSearchResponse,
  NormalizedEvent,
  QuarantinedEvent,
} from '../lib/types'
import { fmtNum, fmtRelative, fmtTimeShort, fmtUtc, truncate } from '../lib/format'

// Deterministic Windows Event ID reference labels (NOT detection alerts)
const EVENT_CLASSIFICATION: Record<number, string> = {
  4624: 'Logon success',
  4625: 'Logon failure',
  4634: 'Logoff',
  4648: 'Explicit credential logon',
  4657: 'Registry value modified',
  4663: 'Object access',
  4672: 'Special privileges assigned',
  4688: 'Process creation',
  4689: 'Process termination',
  4697: 'Service installed (Security)',
  4698: 'Scheduled task created',
  4699: 'Scheduled task deleted',
  4702: 'Scheduled task updated',
  4719: 'Audit policy changed',
  4720: 'User account created',
  4728: 'Member added to security group',
  4732: 'Member added to local group',
  1102: 'Audit log cleared',
  7045: 'Service installed (System)',
  104: 'System log cleared',
  4103: 'PowerShell module execution',
  4104: 'PowerShell script block',
  1: 'Sysmon process creation',
  3: 'Sysmon network connection',
  7: 'Sysmon image loaded',
  8: 'Sysmon remote thread',
  10: 'Sysmon process access',
  11: 'Sysmon file created',
  13: 'Sysmon registry event',
  17: 'Sysmon pipe created',
  18: 'Sysmon pipe connected',
  19: 'Sysmon WMI filter',
  20: 'Sysmon WMI consumer',
  21: 'Sysmon WMI binding',
  22: 'Sysmon DNS query',
  255: 'Sysmon error',
}

const INITIAL_FILTERS = {
  search: '',
  from: '',
  to: '',
  userSid: '',
  hostname: '',
  channel: '',
  eventId: '',
  source: '',
  processName: '',
}

type TzMode = 'UTC' | 'LOCAL'

function formatInTz(iso: string | null | undefined, tz: TzMode): string {
  if (!iso) return 'Unknown'
  if (tz === 'UTC') return fmtUtc(iso)
  const d = new Date(iso)
  if (isNaN(d.getTime())) return String(iso)
  const localTz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Local'
  return `${d.toLocaleString()} (${localTz})`
}

function extractProcessLabel(evt: NormalizedEvent): string {
  const d = evt.data ?? {}
  const candidates = [
    d.image,
    d.new_process_name,
    d.process_name,
    d.parent_image,
    d.command_line,
  ]
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim().length > 0) {
      return c.trim()
    }
  }
  return 'Unknown'
}

function extractActorLabel(evt: NormalizedEvent): string {
  if (evt.sid && evt.sid.trim()) return evt.sid.trim()
  const d = evt.data ?? {}
  for (const k of ['target_user_name', 'subject_user_name', 'user']) {
    const v = d[k]
    if (typeof v === 'string' && v.trim().length > 0) {
      return v.trim()
    }
  }
  return 'Unknown'
}

export default function LiveMonitoring() {
  const [filters, setFilters] = useState(INITIAL_FILTERS)
  const [appliedFilters, setAppliedFilters] = useState(INITIAL_FILTERS)
  const [showFilters, setShowFilters] = useState(true)
  const [tzMode, setTzMode] = useState<TzMode>('UTC')
  const [streamPaused, setStreamPaused] = useState(false)
  const [sseState, setSseState] = useState<'connecting' | 'connected' | 'disconnected'>('connecting')
  const [cursor, setCursor] = useState<string | undefined>(undefined)
  const [selectedEvent, setSelectedEvent] = useState<NormalizedEvent | null>(null)
  const [selectedQuarantined, setSelectedQuarantined] = useState<QuarantinedEvent | null>(null)

  const [eventsData, setEventsData] = useState<NormalizedEvent[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [totalMatching, setTotalMatching] = useState<number>(0)
  const [eventsLoading, setEventsLoading] = useState<boolean>(true)
  const [eventsError, setEventsError] = useState<string | null>(null)

  const collectors = useApi<CollectorStatus[]>(() => api.listCollectors(), [], 10000)
  const quarantined = useApi<QuarantinedEvent[]>(() => api.listQuarantined(100), [], 30000)

  const localTzName = useMemo(
    () => Intl.DateTimeFormat().resolvedOptions().timeZone || 'Local',
    [],
  )

  const buildQueryParams = useCallback(
    (cur?: string): EventQueryParams => {
      const p: EventQueryParams = { limit: 50 }
      if (appliedFilters.hostname.trim()) p.host = appliedFilters.hostname.trim()
      if (appliedFilters.channel.trim()) p.channel = appliedFilters.channel.trim()
      if (appliedFilters.userSid.trim()) p.sid = appliedFilters.userSid.trim()
      if (appliedFilters.source.trim()) p.source = appliedFilters.source.trim()
      if (appliedFilters.processName.trim()) p.process = appliedFilters.processName.trim()
      if (appliedFilters.search.trim()) p.search = appliedFilters.search.trim()
      if (appliedFilters.eventId.trim()) {
        const parsed = Number.parseInt(appliedFilters.eventId.trim(), 10)
        if (!Number.isNaN(parsed) && parsed >= 0) p.event_id = parsed
      }
      if (appliedFilters.from.trim()) {
        const dt = new Date(appliedFilters.from.trim())
        if (!isNaN(dt.getTime())) p.start_time = dt.toISOString()
      }
      if (appliedFilters.to.trim()) {
        const dt = new Date(appliedFilters.to.trim())
        if (!isNaN(dt.getTime())) p.end_time = dt.toISOString()
      }
      if (cur) p.cursor = cur
      return p
    },
    [appliedFilters],
  )

  const fetchEvents = useCallback(
    async (cur?: string, append = false) => {
      setEventsLoading(true)
      setEventsError(null)
      try {
        const res: EventSearchResponse = await api.listEvents(buildQueryParams(cur))
        setEventsData((prev) => {
          if (!append) return res.events
          const existing = new Set(prev.map((e) => e.event_uid))
          return [...prev, ...res.events.filter((e) => !existing.has(e.event_uid))]
        })
        setNextCursor(res.next_cursor)
        setTotalMatching(res.total_matching)
      } catch (err) {
        setEventsError(err instanceof Error ? err.message : 'Failed to load events')
      } finally {
        setEventsLoading(false)
      }
    },
    [buildQueryParams],
  )

  useEffect(() => {
    void fetchEvents(undefined, false)
  }, [fetchEvents])

  // Real-time Server-Sent Events subscription
  const appliedRef = useRef(appliedFilters)
  useEffect(() => {
    appliedRef.current = appliedFilters
  }, [appliedFilters])

  useEffect(() => {
    if (streamPaused) {
      return
    }

    const es = new EventSource(api.streamUrl())

    es.onopen = () => {
      setSseState('connected')
    }

    es.addEventListener('event', (msg: MessageEvent) => {
      try {
        const incoming = JSON.parse(msg.data) as NormalizedEvent
        const f = appliedRef.current
        if (f.hostname && incoming.host !== f.hostname.trim().toLowerCase()) return
        if (f.channel && incoming.channel !== f.channel.trim()) return
        if (f.eventId && String(incoming.event_id) !== f.eventId.trim()) return
        if (f.source && incoming.source !== f.source.trim()) return

        setEventsData((prev) => {
          if (prev.some((e) => e.event_uid === incoming.event_uid)) return prev
          return [incoming, ...prev].slice(0, 200)
        })
        setTotalMatching((n) => n + 1)
      } catch {
        /* ignore malformed SSE payload */
      }
    })

    es.onerror = () => {
      setSseState('disconnected')
    }

    return () => {
      es.close()
    }
  }, [streamPaused])

  const online = (collectors.data ?? []).filter(
    (c) => c.status === 'healthy' || c.status === 'online',
  )

  const setF = (k: keyof typeof INITIAL_FILTERS) => (v: string) =>
    setFilters((f) => ({ ...f, [k]: v }))

  const applyFilterChanges = () => {
    setCursor(undefined)
    setAppliedFilters(filters)
  }

  const resetFilters = () => {
    setCursor(undefined)
    setFilters(INITIAL_FILTERS)
    setAppliedFilters(INITIAL_FILTERS)
  }

  return (
    <>
      <PageHeader
        title="Live Monitoring"
        subtitle="Real-time Windows event stream from isolated lab VM sensors (P4 detections pending)"
        actions={
          <div className="flex items-center gap-2 text-[11px]">
            <select
              aria-label="Timezone"
              value={tzMode}
              onChange={(e) => setTzMode(e.target.value as TzMode)}
              className="rounded border border-[#2a3040] bg-[#171b24] px-2 py-1 text-slate-300 focus:border-[#7c6cf6]/60 focus:outline-none"
            >
              <option value="UTC">Display: UTC</option>
              <option value="LOCAL">Display: {localTzName}</option>
            </select>
            <span
              className={`inline-flex items-center gap-1.5 rounded border px-2 py-1 ${
                sseState === 'connected' && !streamPaused
                  ? 'border-green-400/30 bg-green-400/10 text-green-300'
                  : 'border-slate-500/30 bg-slate-500/10 text-slate-400'
              }`}
            >
              <span
                className={`inline-block h-1.5 w-1.5 rounded-full ${
                  sseState === 'connected' && !streamPaused
                    ? 'animate-pulse bg-green-400'
                    : 'bg-slate-500'
                }`}
              />
              {streamPaused
                ? 'Stream paused'
                : sseState === 'connected'
                  ? `SSE Live (${online.length} active)`
                  : 'Reconnecting SSE…'}
            </span>
            <button
              onClick={() => setStreamPaused((p) => !p)}
              className="inline-flex items-center gap-1 rounded border border-[#2a3040] bg-[#171b24] px-2 py-1 text-slate-300 hover:border-[#3a415a]"
            >
              {streamPaused ? <Play size={12} /> : <Pause size={12} />}
              {streamPaused ? 'Resume' : 'Pause'}
            </button>
            <button
              onClick={() => setShowFilters((s) => !s)}
              className="inline-flex items-center gap-1.5 rounded border border-[#2a3040] bg-[#171b24] px-2 py-1 text-slate-300 hover:border-[#3a415a]"
            >
              <Filter size={12} /> {showFilters ? 'Hide filters' : 'Show filters'}
            </button>
          </div>
        }
      />
      <PageBody>
        {/* Endpoint status row — REAL collector heartbeat data */}
        <div className="mb-3 grid grid-cols-1 gap-3 md:grid-cols-3">
          {collectors.loading && !collectors.data ? (
            <div className="md:col-span-3">
              <LoadingState label="Checking endpoint status…" />
            </div>
          ) : collectors.error ? (
            <div className="md:col-span-3">
              <ErrorState error={collectors.error} onRetry={() => void collectors.refresh()} />
            </div>
          ) : (collectors.data?.length ?? 0) === 0 ? (
            <div className="md:col-span-3">
              <Panel dense>
                <EmptyState
                  title="No Windows endpoints connected"
                  message="No collector has registered via heartbeat. Extract SOC-Prime-Windows-Sensor.zip inside the Windows 10 VM and double-click INSTALL-AND-START.bat."
                  icon={<MonitorSmartphone size={26} />}
                />
              </Panel>
            </div>
          ) : (
            collectors.data!.map((c) => (
              <Panel key={c.collector_id} dense className="p-0">
                <div className="flex items-center justify-between px-3 py-2.5">
                  <div className="flex items-center gap-2.5">
                    <span
                      className={`inline-block h-2.5 w-2.5 rounded-full ${
                        c.status === 'healthy'
                          ? 'bg-green-400'
                          : c.status === 'offline'
                            ? 'bg-red-400'
                            : 'bg-yellow-400'
                      }`}
                    />
                    <div>
                      <div className="text-[13px] font-medium text-slate-200">{c.host}</div>
                      <div className="text-[11px] text-slate-500">
                        {c.collector_id} · v{c.collector_version} · {c.status}
                      </div>
                    </div>
                  </div>
                  <div className="text-right text-[11px] text-slate-400">
                    <div>lag {fmtNum(c.total_lag_events)} events</div>
                    <div className="text-slate-500">seen {fmtRelative(c.last_seen_utc)}</div>
                  </div>
                </div>
                {c.resource_usage && (
                  <div className="flex flex-wrap gap-3 border-t border-[#232836] bg-[#10131a] px-3 py-1.5 text-[10.5px] text-slate-400">
                    <span>WS: {c.resource_usage.working_set_mb ?? '—'} MB</span>
                    <span>CPU: {c.resource_usage.cpu_time_seconds ?? '—'} s</span>
                    <span>Session TX: {c.resource_usage.events_sent_session ?? 0}</span>
                    {c.resource_usage.last_successful_tx_utc && (
                      <span>Last TX: {fmtRelative(c.resource_usage.last_successful_tx_utc)}</span>
                    )}
                  </div>
                )}
                <div className="flex flex-wrap gap-1.5 border-t border-[#232836] px-3 py-2">
                  {c.channels.map((ch) => (
                    <span
                      key={ch.channel}
                      className="rounded bg-[#171b24] px-1.5 py-0.5 text-[10.5px] text-slate-400 ring-1 ring-[#232836]"
                    >
                      {ch.channel} · #{fmtNum(ch.last_record_id)}
                      {ch.lag_events != null && ch.lag_events > 0 ? ` (+${ch.lag_events})` : ''}
                    </span>
                  ))}
                </div>
              </Panel>
            ))
          )}
        </div>

        {/* Filters */}
        {showFilters && (
          <Panel title="Filters (backed by EventStore)" className="mb-3">
            <div className="grid grid-cols-2 gap-2 md:grid-cols-5">
              <FilterInput label="Full-text search" value={filters.search} onChange={setF('search')} icon />
              <FilterInput label="Hostname" value={filters.hostname} onChange={setF('hostname')} placeholder="win10-home" />
              <FilterInput label="Channel" value={filters.channel} onChange={setF('channel')} placeholder="Security" />
              <FilterInput label="Event ID" value={filters.eventId} onChange={setF('eventId')} placeholder="4688" />
              <FilterInput label="User / SID" value={filters.userSid} onChange={setF('userSid')} placeholder="S-1-5-..." />
              <FilterInput label="Process / CmdLine" value={filters.processName} onChange={setF('processName')} placeholder="powershell.exe" />
              <FilterSelect
                label="Event source"
                value={filters.source}
                onChange={setF('source')}
                options={['', 'collector', 'upload', 'wazuh']}
                labels={['All sources', 'Collector', 'Upload', 'Wazuh']}
              />
              <FilterInput label="From (Local)" value={filters.from} onChange={setF('from')} type="datetime-local" />
              <FilterInput label="To (Local)" value={filters.to} onChange={setF('to')} type="datetime-local" />
              <div className="flex items-end gap-2">
                <button
                  onClick={applyFilterChanges}
                  className="inline-flex items-center gap-1.5 rounded bg-[#7c6cf6]/20 px-3 py-1.5 text-[11.5px] font-medium text-[#c4baff] ring-1 ring-[#7c6cf6]/40 hover:bg-[#7c6cf6]/30"
                >
                  Apply
                </button>
                <button
                  onClick={resetFilters}
                  className="inline-flex items-center gap-1 rounded border border-[#2a3040] bg-[#171b24] px-2.5 py-1.5 text-[11.5px] text-slate-300 hover:border-[#3a415a]"
                >
                  <X size={12} /> Reset
                </button>
              </div>
            </div>
          </Panel>
        )}

        {/* Real incoming & historical normalized events */}
        <Panel
          title="Normalized Windows Events (Verbatim Evidence Preserved)"
          actions={
            <div className="flex items-center gap-3 text-[11px] text-slate-400">
              <span>
                Showing {fmtNum(eventsData.length)} of {fmtNum(totalMatching)} stored · TZ:{' '}
                {tzMode === 'UTC' ? 'UTC' : localTzName}
              </span>
              <button
                onClick={() => void fetchEvents(undefined, false)}
                className="inline-flex items-center gap-1 rounded border border-[#2a3040] bg-[#171b24] px-2 py-0.5 text-slate-300 hover:border-[#3a415a]"
              >
                <RefreshCw size={11} /> Refresh
              </button>
            </div>
          }
          dense
        >
          {eventsLoading && eventsData.length === 0 ? (
            <LoadingState label="Querying stored Windows events…" />
          ) : eventsError ? (
            <ErrorState error={eventsError} onRetry={() => void fetchEvents(undefined, false)} />
          ) : eventsData.length === 0 ? (
            <EmptyState
              title="No matching Windows events stored yet"
              message="Start the collector inside your Windows 10 VM using INSTALL-AND-START.bat or trigger an admin action (e.g. open PowerShell or check Event Viewer). Real ingested events appear here automatically via SSE."
              icon={<Radar size={28} />}
            />
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[12px]">
                  <thead className="text-[10.5px] uppercase tracking-wider text-slate-500">
                    <tr className="border-b border-[#232836]">
                      <th className="px-3 py-2 font-medium">Event Time ({tzMode})</th>
                      <th className="px-3 py-2 font-medium">Host</th>
                      <th className="px-3 py-2 font-medium">Channel</th>
                      <th className="px-3 py-2 font-medium">Event ID / Label</th>
                      <th className="px-3 py-2 font-medium">Actor / SID</th>
                      <th className="px-3 py-2 font-medium">Process / Command</th>
                      <th className="px-3 py-2 font-medium">Source</th>
                      <th className="px-3 py-2"></th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1c212c]">
                    {eventsData.map((evt) => {
                      const label = EVENT_CLASSIFICATION[evt.event_id] ?? 'Windows event'
                      const proc = extractProcessLabel(evt)
                      const actor = extractActorLabel(evt)
                      return (
                        <tr key={evt.event_uid} className="hover:bg-[#161a22]">
                          <td className="tabular whitespace-nowrap px-3 py-2 text-[11px] text-slate-300">
                            {formatInTz(evt.event_time_utc, tzMode)}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 font-medium text-slate-200">
                            {evt.host || 'Unknown'}
                          </td>
                          <td className="px-3 py-2 text-slate-400">
                            {evt.channel || 'Unknown'}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2">
                            <span className="rounded bg-[#171b24] px-1.5 py-0.5 font-mono text-[11px] text-[#b3a7ff] ring-1 ring-[#7c6cf6]/30">
                              {evt.event_id}
                            </span>{' '}
                            <span className="text-[11px] text-slate-400">{label}</span>
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-400">
                            {truncate(actor, 28)}
                          </td>
                          <td className="max-w-[260px] truncate px-3 py-2 font-mono text-[11px] text-slate-300">
                            {truncate(proc, 48)}
                          </td>
                          <td className="px-3 py-2 text-[11px] text-slate-400">{evt.source}</td>
                          <td className="px-3 py-2 text-right">
                            <button
                              onClick={() => setSelectedEvent(evt)}
                              className="inline-flex items-center gap-1 rounded border border-[#2a3040] bg-[#171b24] px-2 py-0.5 text-[11px] text-slate-300 hover:border-[#3a415a]"
                            >
                              <Eye size={11} /> Evidence
                            </button>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
              {nextCursor && (
                <div className="flex justify-center border-t border-[#232836] py-2.5">
                  <button
                    onClick={() => {
                      setCursor(nextCursor)
                      void fetchEvents(nextCursor, true)
                    }}
                    disabled={eventsLoading}
                    className="rounded border border-[#2a3040] bg-[#171b24] px-3 py-1 text-[11.5px] text-slate-300 hover:border-[#3a415a] disabled:opacity-50"
                  >
                    {eventsLoading && cursor ? 'Loading…' : 'Load older events'}
                  </button>
                </div>
              )}
            </>
          )}
        </Panel>

        {/* Quarantine review — REAL backend data */}
        <div className="mt-3">
          <Panel title="Quarantined raw events (malformed or mismatched payloads)" dense>
            {quarantined.loading && !quarantined.data ? (
              <LoadingState label="Loading quarantine…" />
            ) : quarantined.error ? (
              <ErrorState error={quarantined.error} onRetry={() => void quarantined.refresh()} />
            ) : (quarantined.data?.length ?? 0) === 0 ? (
              <EmptyState
                title="Quarantine is empty"
                message="Raw collector payloads that fail normalization are quarantined here cleanly. Nothing is quarantined currently."
              />
            ) : (
              <table className="w-full text-left text-[12px]">
                <thead className="text-[10.5px] uppercase tracking-wider text-slate-500">
                  <tr className="border-b border-[#232836]">
                    <th className="px-3 py-2 font-medium">Quarantine UID</th>
                    <th className="px-3 py-2 font-medium">Collector</th>
                    <th className="px-3 py-2 font-medium">Channel</th>
                    <th className="px-3 py-2 font-medium">Record</th>
                    <th className="px-3 py-2 font-medium">Error</th>
                    <th className="px-3 py-2 font-medium">Time</th>
                    <th className="px-3 py-2"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1c212c]">
                  {quarantined.data!.map((q) => (
                    <tr key={q.quarantine_uid} className="hover:bg-[#161a22]">
                      <td className="tabular px-3 py-2 font-mono text-[11px] text-slate-400">
                        {truncate(q.quarantine_uid, 22)}
                      </td>
                      <td className="px-3 py-2 text-slate-300">{q.collector_id}</td>
                      <td className="px-3 py-2 text-slate-300">{q.channel_hint}</td>
                      <td className="tabular px-3 py-2 text-slate-300">{q.record_id_hint}</td>
                      <td className="px-3 py-2 text-orange-300">{truncate(q.error_code, 32)}</td>
                      <td className="px-3 py-2 text-slate-400">{fmtTimeShort(q.quarantined_at_utc)}</td>
                      <td className="px-3 py-2 text-right">
                        <button
                          onClick={() => setSelectedQuarantined(q)}
                          className="inline-flex items-center gap-1 rounded border border-[#2a3040] bg-[#171b24] px-2 py-0.5 text-[11px] text-slate-300 hover:border-[#3a415a]"
                        >
                          <Eye size={11} /> Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>
        </div>
      </PageBody>

      {/* Evidence drawer — quarantined raw payload */}
      {selectedQuarantined && (
        <Drawer
          title={`Quarantined record · ${selectedQuarantined.quarantine_uid.slice(0, 18)}…`}
          onClose={() => setSelectedQuarantined(null)}
        >
          <DrawerMeta
            rows={[
              ['Quarantine UID', selectedQuarantined.quarantine_uid],
              ['Batch ID', selectedQuarantined.batch_id],
              ['Collector', selectedQuarantined.collector_id],
              ['Channel hint', selectedQuarantined.channel_hint],
              ['Record ID hint', String(selectedQuarantined.record_id_hint)],
              ['Error code', selectedQuarantined.error_code],
              ['Error detail', selectedQuarantined.error_detail],
              ['SHA-256', selectedQuarantined.raw_sha256],
              ['Status', selectedQuarantined.status],
            ]}
          />
          <h4 className="mb-1.5 mt-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Original raw payload (untrusted — displayed as plain text)
          </h4>
          <pre className="max-h-[50vh] overflow-auto whitespace-pre-wrap break-all rounded border border-[#232836] bg-[#0d1015] p-2.5 font-mono text-[11px] leading-relaxed text-slate-400">
            {selectedQuarantined.raw_payload}
          </pre>
        </Drawer>
      )}

      {/* Evidence drawer — normalized event */}
      {selectedEvent && (
        <EventEvidenceDrawer
          event={selectedEvent}
          tzMode={tzMode}
          onClose={() => setSelectedEvent(null)}
        />
      )}
    </>
  )
}

function EventEvidenceDrawer({
  event,
  tzMode,
  onClose,
}: {
  event: NormalizedEvent
  tzMode: TzMode
  onClose: () => void
}) {
  return (
    <Drawer title={`Event evidence · ID ${event.event_id}`} onClose={onClose}>
      <DrawerMeta
        rows={[
          ['Event UID', event.event_uid],
          ['Event time', formatInTz(event.event_time_utc, tzMode)],
          ['Ingested (UTC)', fmtUtc(event.ingested_at_utc)],
          ['Host', event.host || 'Unknown'],
          ['Channel', event.channel || 'Unknown'],
          ['Provider', event.provider ?? 'Unknown'],
          ['Event ID', String(event.event_id)],
          ['Record ID', String(event.record_id)],
          ['User / SID', event.sid ?? 'Unknown'],
          ['Logon type', event.logon_type != null ? String(event.logon_type) : 'Unknown'],
          ['SHA-256', event.raw_sha256],
          ['Truncated', event.truncated ? 'Yes' : 'No'],
          ['Source', event.source],
        ]}
      />
      <h4 className="mb-1.5 mt-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        Normalized EventData (Canonical snake_case)
      </h4>
      <pre className="max-h-56 overflow-auto rounded border border-[#232836] bg-[#0d1015] p-2.5 font-mono text-[11px] leading-relaxed text-slate-400">
        {JSON.stringify(event.data, null, 2)}
      </pre>
      <h4 className="mb-1.5 mt-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        Original raw Windows XML evidence (untrusted — rendered as plain text)
      </h4>
      <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded border border-[#232836] bg-[#0d1015] p-2.5 font-mono text-[11px] leading-relaxed text-slate-400">
        {event.raw}
      </pre>
    </Drawer>
  )
}

export function Drawer({
  title,
  onClose,
  children,
}: {
  title: string
  onClose: () => void
  children: React.ReactNode
}) {
  return (
    <div className="fixed inset-0 z-30 flex justify-end bg-black/50" onClick={onClose}>
      <aside
        className="flex h-full w-[540px] max-w-[92vw] flex-col border-l border-[#232836] bg-[#12151c] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="flex items-center justify-between border-b border-[#232836] px-4 py-3">
          <h3 className="truncate text-[13px] font-semibold text-slate-100">{title}</h3>
          <button onClick={onClose} className="text-slate-500 hover:text-slate-200">
            <X size={16} />
          </button>
        </header>
        <div className="flex-1 overflow-y-auto p-4">{children}</div>
      </aside>
    </div>
  )
}

function DrawerMeta({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="grid grid-cols-[130px_1fr] gap-x-3 gap-y-1.5 rounded-md border border-[#232836] bg-[#0f1218] p-3">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-[11px] text-slate-500">{k}</dt>
          <dd className="break-all font-mono text-[11.5px] text-slate-300">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

function FilterInput({
  label,
  value,
  onChange,
  type = 'text',
  placeholder,
  icon,
}: {
  label: string
  value: string
  onChange: (v: string) => void
  type?: string
  placeholder?: string
  icon?: boolean
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-[10.5px] font-medium uppercase tracking-wider text-slate-500">
        {label}
      </span>
      <div className="relative">
        {icon && (
          <Search
            size={12}
            className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-slate-600"
          />
        )}
        <input
          type={type}
          value={value}
          placeholder={placeholder}
          onChange={(e) => onChange(e.target.value)}
          className={`w-full rounded border border-[#2a3040] bg-[#0f1218] py-1.5 text-[12px] text-slate-200 placeholder:text-slate-600 focus:border-[#7c6cf6]/60 focus:outline-none ${
            icon ? 'pl-7 pr-2' : 'px-2'
          }`}
        />
      </div>
    </label>
  )
}

function FilterSelect({
  label,
  value,
  onChange,
  options,
  labels,
}: {
  label: string
  value: string
  onChange: (v: string) => void
  options: string[]
  labels: string[]
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-[10.5px] font-medium uppercase tracking-wider text-slate-500">
        {label}
      </span>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="w-full rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1.5 text-[12px] text-slate-200 focus:border-[#7c6cf6]/60 focus:outline-none"
      >
        {options.map((o, i) => (
          <option key={o || 'all'} value={o}>
            {labels[i]}
          </option>
        ))}
      </select>
    </label>
  )
}
