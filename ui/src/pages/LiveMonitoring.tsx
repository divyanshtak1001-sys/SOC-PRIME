import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  ArrowUp,
  ChevronDown,
  ChevronRight,
  Eye,
  Filter,
  Loader2,
  MonitorSmartphone,
  Radar,
  X,
} from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { SmartFilterBar, type SmartFilterValues } from '../components/SmartFilterBar'
import { EmptyState, ErrorState, LoadingState, Panel, SeverityBadge } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import type {
  CollectorStatus,
  CompactEvent,
  DetectionFinding,
  NormalizedEvent,
  QuarantinedEvent,
} from '../lib/types'
import { fmtNum, fmtRelative, fmtTimeShort, fmtUtc, truncate } from '../lib/format'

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
  4698: 'Scheduled task created',
  4699: 'Scheduled task deleted',
  4719: 'Audit policy changed',
  4720: 'User account created',
  4728: 'Member added to security group',
  4732: 'Member added to local group',
  1102: 'Audit log cleared',
  104: 'System log cleared',
  1: 'Sysmon process creation',
  3: 'Sysmon network connection',
  7: 'Sysmon image loaded',
  8: 'Sysmon remote thread',
  10: 'Sysmon process access',
  11: 'Sysmon file created',
  13: 'Sysmon registry event',
  15: 'Sysmon file stream hash',
  22: 'Sysmon DNS query',
  23: 'Sysmon file delete',
  26: 'Sysmon file delete detected',
  255: 'Sysmon error',
}

const PRESET_LIMITS = [25, 50, 100, 200, 500] as const

function normalizedToCompact(ev: NormalizedEvent): CompactEvent {
  const data = ev.data ?? {}
  const str = (...keys: string[]) => {
    for (const k of keys) {
      const v = data[k]
      if (typeof v === 'string' && v.trim() && v.trim() !== '-') return v.trim()
    }
    return null
  }
  const srcIp = str('source_ip', 'source_ip_address', 'source_address', 'src_ip', 'ip_address')
  const dstIp = str('destination_ip', 'destination_ip_address', 'destination_address', 'dest_ip')
  const dstPort = str('destination_port', 'dest_port', 'dst_port')
  const net = srcIp || dstIp ? `${srcIp ?? '—'} -> ${dstIp ?? '—'}${dstPort ? `:${dstPort}` : ''}` : null
  const label = EVENT_CLASSIFICATION[ev.event_id] ?? `Windows Event ID ${ev.event_id}`
  const proc = str('image', 'process_name', 'new_process_name')
  const user = str('target_user_name', 'subject_user_name', 'user', 'account_name')
  const dom = str('query_name', 'query_name_full')
  const parts = [
    proc ? `process ${proc.split('\\').pop()}` : null,
    user ? `user ${user}` : null,
    dom ? `DNS ${dom}` : null,
    net,
  ].filter(Boolean)
  return {
    event_uid: ev.event_uid,
    event_time_utc: ev.event_time_utc,
    ingested_at_utc: ev.ingested_at_utc,
    source: ev.source,
    host: ev.host,
    channel: ev.channel,
    provider: ev.provider,
    event_id: ev.event_id,
    record_id: ev.record_id,
    sid: ev.sid,
    logon_type: ev.logon_type,
    truncated: ev.truncated,
    ingest_batch_id: ev.ingest_batch_id,
    short_description: parts.length ? `${label}: ${parts.slice(0, 3).join(', ')}` : `${label} on ${ev.host}`,
    user,
    process: proc,
    parent_process: str('parent_image', 'parent_process_name'),
    network_summary: net,
    domain: dom,
    file_hash: str('hashes', 'sha256', 'md5'),
    data_preview: data,
  }
}

function matchesCompactFilters(ev: CompactEvent, f: SmartFilterValues, extraChannel: string, extraProvider: string, extraSource: string): boolean {
  if (f.host && ev.host.toLowerCase() !== f.host.toLowerCase()) return false
  if (f.host_contains && !ev.host.toLowerCase().includes(f.host_contains.toLowerCase())) return false
  const channel = extraChannel || f.channel
  if (channel && ev.channel !== channel) return false
  const provider = extraProvider || f.provider
  if (provider && !(ev.provider ?? '').toLowerCase().includes(provider.toLowerCase())) return false
  if (extraSource && ev.source !== extraSource) return false
  if (f.event_id != null && ev.event_id !== f.event_id) return false
  if (f.event_ids?.length && !f.event_ids.includes(ev.event_id)) return false
  if (f.sid && ev.sid !== f.sid) return false
  if (f.user) {
    const uNeedle = f.user.toLowerCase()
    if (!`${ev.user ?? ''} ${ev.sid ?? ''}`.toLowerCase().includes(uNeedle)) return false
  }
  if (f.process && !`${ev.process ?? ''} ${ev.parent_process ?? ''}`.toLowerCase().includes(f.process.toLowerCase())) return false
  if (f.ip && !`${ev.network_summary ?? ''} ${JSON.stringify(ev.data_preview)}`.includes(f.ip)) return false
  if (f.domain && !(ev.domain ?? '').toLowerCase().includes(f.domain.toLowerCase())) return false
  if (f.file_hash && !(ev.file_hash ?? '').toLowerCase().includes(f.file_hash.toLowerCase())) return false
  if (f.start_time && Date.parse(ev.event_time_utc) < Date.parse(f.start_time)) return false
  if (f.end_time && Date.parse(ev.event_time_utc) > Date.parse(f.end_time)) return false
  if (f.search) {
    const text = `${ev.event_uid} ${ev.event_id} ${ev.host} ${ev.channel} ${ev.provider ?? ''} ${ev.short_description} ${JSON.stringify(ev.data_preview)}`.toLowerCase()
    if (!text.includes(f.search.toLowerCase())) return false
  }
  return true
}

function dedupeAndSort(list: CompactEvent[]): CompactEvent[] {
  const map = new Map<string, CompactEvent>()
  for (const item of list) {
    if (!map.has(item.event_uid)) map.set(item.event_uid, item)
  }
  return [...map.values()].sort(
    (a, b) => Date.parse(b.event_time_utc) - Date.parse(a.event_time_utc),
  )
}

export default function LiveMonitoring() {
  const [smartFilters, setSmartFilters] = useState<SmartFilterValues>({ rawQuery: '', windowMinutes: 1440 })
  const [channelFilter, setChannelFilter] = useState('')
  const [providerFilter, setProviderFilter] = useState('')
  const [sourceFilter, setSourceFilter] = useState('')
  const [showFilters, setShowFilters] = useState(true)

  const [displayLimit, setDisplayLimit] = useState<number>(50)
  const [customLimitText, setCustomLimitText] = useState('50')

  const [events, setEvents] = useState<CompactEvent[]>([])
  const [pendingLive, setPendingLive] = useState<CompactEvent[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [totalMatching, setTotalMatching] = useState<number>(0)
  const [totalStored, setTotalStored] = useState<number>(0)
  const [loadingEvents, setLoadingEvents] = useState(true)
  const [loadingMore, setLoadingMore] = useState(false)
  const [eventLoadError, setEventLoadError] = useState<string | null>(null)

  const [expandedUids, setExpandedUids] = useState<Record<string, boolean>>({})
  const [eventDetails, setEventDetails] = useState<Record<string, NormalizedEvent>>({})
  const [loadingDetailUid, setLoadingDetailUid] = useState<Record<string, boolean>>({})
  const [detailErrorUid, setDetailErrorUid] = useState<Record<string, string>>({})

  const [selectedQuarantined, setSelectedQuarantined] = useState<QuarantinedEvent | null>(null)
  const [streamStatus, setStreamStatus] = useState<'connecting' | 'connected' | 'reconnecting'>('connecting')

  const streamBoxRef = useRef<HTMLDivElement>(null)
  const expandedCountRef = useRef(0)
  expandedCountRef.current = Object.values(expandedUids).filter(Boolean).length

  const collectors = useApi<CollectorStatus[]>(() => api.listCollectors(), [], 15000)
  const health = useApi(() => api.health(), [], 10000)
  const summary = useApi(() => api.eventsSummary(15), [], 10000)
  const detections = useApi(() => api.detections(60), [], 15000)
  const quarantined = useApi<QuarantinedEvent[]>(() => api.listQuarantined(100), [], 30000)

  const buildParams = useCallback(
    (cursor?: string) => ({
      search: smartFilters.search || undefined,
      host: smartFilters.host || undefined,
      host_contains: smartFilters.host_contains || undefined,
      channel: channelFilter || smartFilters.channel || undefined,
      provider: providerFilter || smartFilters.provider || undefined,
      event_id: smartFilters.event_id,
      event_ids: smartFilters.event_ids?.length ? smartFilters.event_ids.join(',') : undefined,
      sid: smartFilters.sid || undefined,
      user: smartFilters.user || undefined,
      source: sourceFilter || undefined,
      process: smartFilters.process || undefined,
      ip: smartFilters.ip || undefined,
      domain: smartFilters.domain || undefined,
      file_hash: smartFilters.file_hash || undefined,
      start_time: smartFilters.start_time || undefined,
      end_time: smartFilters.end_time || undefined,
      cursor,
      limit: displayLimit,
    }),
    [smartFilters, channelFilter, providerFilter, sourceFilter, displayLimit],
  )

  const queryKey = JSON.stringify(buildParams())

  // Initial & filter-triggered backend fetch with AbortController
  useEffect(() => {
    const ctrl = new AbortController()
    setLoadingEvents(true)
    setEventLoadError(null)
    setPendingLive([])
    void api
      .listEventsCompact(buildParams(), ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return
        setEvents(dedupeAndSort(res.events))
        setNextCursor(res.next_cursor)
        setTotalMatching(res.total_matching)
        setTotalStored(res.total_stored)
        setLoadingEvents(false)
      })
      .catch((error: unknown) => {
        if (ctrl.signal.aborted) return
        if (error instanceof DOMException && error.name === 'AbortError') return
        setEventLoadError(error instanceof Error ? error.message : String(error))
        setLoadingEvents(false)
      })
    return () => ctrl.abort()
  }, [queryKey, buildParams])

  // Live SSE ingestion that respects reading & scroll position
  const filterStateRef = useRef({ smartFilters, channelFilter, providerFilter, sourceFilter, displayLimit })
  filterStateRef.current = { smartFilters, channelFilter, providerFilter, sourceFilter, displayLimit }

  useEffect(() => {
    const streamSince = new Date(Date.now() - 1000).toISOString()
    const stream = new EventSource(api.streamUrl(streamSince))
    stream.onopen = () => setStreamStatus('connected')
    stream.onerror = () => setStreamStatus('reconnecting')
    stream.addEventListener('event', (message) => {
      try {
        const rawEvt = JSON.parse((message as MessageEvent<string>).data) as NormalizedEvent
        const compact = normalizedToCompact(rawEvt)
        // Cache full detail immediately so Read More is instant for live-streamed events
        setEventDetails((prev) => ({ ...prev, [rawEvt.event_uid]: rawEvt }))
        setTotalStored((prev) => prev + 1)

        const { smartFilters: sf, channelFilter: ch, providerFilter: pr, sourceFilter: sr, displayLimit: lim } = filterStateRef.current
        if (!matchesCompactFilters(compact, sf, ch, pr, sr)) return

        setTotalMatching((prev) => prev + 1)
        const box = streamBoxRef.current
        const isReading = (box && box.scrollTop > 32) || expandedCountRef.current > 0
        if (isReading) {
          setPendingLive((prev) => dedupeAndSort([compact, ...prev]))
        } else {
          setEvents((prev) => dedupeAndSort([compact, ...prev]).slice(0, Math.max(lim, prev.length)))
        }
      } catch {
        setEventLoadError('The event stream returned an unreadable event.')
      }
    })
    return () => stream.close()
  }, [])

  async function loadMore() {
    if (!nextCursor || loadingMore) return
    setLoadingMore(true)
    try {
      const res = await api.listEventsCompact(buildParams(nextCursor))
      setEvents((prev) => dedupeAndSort([...prev, ...res.events]))
      setNextCursor(res.next_cursor)
      setTotalMatching(res.total_matching)
      setTotalStored(res.total_stored)
    } catch (error) {
      setEventLoadError(error instanceof Error ? error.message : String(error))
    } finally {
      setLoadingMore(false)
    }
  }

  function jumpToNewest() {
    if (pendingLive.length > 0) {
      setEvents((prev) => dedupeAndSort([...pendingLive, ...prev]))
      setPendingLive([])
    }
    if (streamBoxRef.current) {
      streamBoxRef.current.scrollTo({ top: 0, behavior: 'smooth' })
    }
  }

  async function toggleExpand(event: CompactEvent) {
    const uid = event.event_uid
    const nextOpen = !expandedUids[uid]
    setExpandedUids((prev) => ({ ...prev, [uid]: nextOpen }))
    if (nextOpen && !eventDetails[uid] && !loadingDetailUid[uid]) {
      setLoadingDetailUid((prev) => ({ ...prev, [uid]: true }))
      setDetailErrorUid((prev) => {
        const copy = { ...prev }
        delete copy[uid]
        return copy
      })
      try {
        const full = await api.getEvent(uid)
        setEventDetails((prev) => ({ ...prev, [uid]: full }))
      } catch (err) {
        setDetailErrorUid((prev) => ({
          ...prev,
          [uid]: err instanceof Error ? err.message : String(err),
        }))
      } finally {
        setLoadingDetailUid((prev) => ({ ...prev, [uid]: false }))
      }
    }
  }

  function applyCustomLimit() {
    const parsed = Number.parseInt(customLimitText, 10)
    if (!Number.isNaN(parsed)) {
      const clamped = Math.max(10, Math.min(500, parsed))
      setDisplayLimit(clamped)
      setCustomLimitText(String(clamped))
    }
  }

  const findingByEventUid = useMemo(() => {
    const map = new Map<string, DetectionFinding[]>()
    for (const f of detections.data ?? []) {
      for (const uid of f.event_uids) {
        const arr = map.get(uid) ?? []
        arr.push(f)
        map.set(uid, arr)
      }
    }
    return map
  }, [detections.data])

  const online = (collectors.data ?? []).filter((c) => c.status === 'healthy' || c.status === 'online')
  const severityFilter = smartFilters.severities ?? []
  const severityFilteredFindings = useMemo(() => {
    if (!severityFilter.length) return detections.data ?? []
    return (detections.data ?? []).filter((finding) => severityFilter.includes(finding.severity))
  }, [detections.data, severityFilter])

  const latestIngested = summary.data?.latest_ingested_at_utc ?? events[0]?.ingested_at_utc
  const channelOptions = useMemo(() => {
    const set = new Set<string>()
    for (const ch of summary.data?.channels ?? []) set.add(ch.channel)
    for (const ev of events) set.add(ev.channel)
    return [...set].sort()
  }, [summary.data, events])

  const providerOptions = useMemo(() => {
    const set = new Set<string>()
    for (const ev of events) if (ev.provider) set.add(ev.provider)
    return [...set].sort()
  }, [events])

  return (
    <>
      <PageHeader
        title="Live Monitoring"
        subtitle="Real-time Windows event stream from native endpoint collectors"
        actions={
          <div className="flex items-center gap-2 text-[11px]">
            <span
              className={`inline-flex items-center gap-1.5 rounded border px-2 py-1 ${
                streamStatus === 'connected'
                  ? 'border-green-400/30 bg-green-400/10 text-green-300'
                  : 'border-yellow-400/30 bg-yellow-400/10 text-yellow-300'
              }`}
            >
              <span
                className={`inline-block h-1.5 w-1.5 rounded-full ${
                  streamStatus === 'connected' ? 'animate-pulse bg-green-400' : 'bg-yellow-400'
                }`}
              />
              {streamStatus === 'connected'
                ? 'Live stream connected'
                : streamStatus === 'connecting'
                  ? 'Connecting to live stream'
                  : 'Reconnecting to live stream'}
            </span>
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
        <div className="mb-3 grid grid-cols-1 gap-3 md:grid-cols-3">
          <Panel title="Ingestion status" dense>
            <div className="space-y-1 p-3 text-[11.5px] text-slate-400">
              <div>
                Event stream: <span className="text-slate-200">{streamStatus}</span>
              </div>
              <div>
                Backend:{' '}
                <span className={health.data?.ready ? 'text-green-300' : 'text-red-300'}>
                  {health.loading && !health.data ? 'checking' : health.data?.ready ? 'ready' : 'unavailable'}
                </span>
              </div>
              <div>
                Collectors online: <span className="text-slate-200">{online.length}</span>
              </div>
              <div>
                Latest ingestion:{' '}
                <span className="text-slate-200">
                  {latestIngested ? fmtUtc(latestIngested) : 'No events ingested yet'}
                </span>
              </div>
              {summary.error && <div className="text-orange-300">Summary unavailable: {summary.error}</div>}
              {eventLoadError && <div className="text-red-300">Event query: {eventLoadError}</div>}
            </div>
          </Panel>
          <Panel title="Real event counts" dense>
            <div className="p-3">
              <div className="text-2xl font-semibold text-slate-100">
                {summary.data ? fmtNum(summary.data.total_events) : '—'}
              </div>
              <div className="text-[11px] text-slate-500">
                {summary.data
                  ? `${fmtNum(summary.data.recent_15m_events)} in the last 15 minutes`
                  : 'Waiting for backend summary'}
              </div>
            </div>
          </Panel>
          <Panel title="Detection status" dense>
            <div className="p-3">
              <div className={`text-[12px] font-medium ${detections.error ? 'text-red-300' : 'text-slate-200'}`}>
                {detections.error
                  ? 'Detection results unavailable'
                  : detections.data
                    ? `${fmtNum(detections.data.length)} findings in the last 60 minutes`
                    : 'Loading detection results'}
              </div>
              <div className="mt-1 text-[11px] text-slate-500">
                Sigma rules and event correlations run against stored Windows evidence.
              </div>
              {detections.error && <div className="mt-1 text-[11px] text-red-300">{detections.error}</div>}
            </div>
          </Panel>
        </div>

        <Panel title={`Detections and correlations (last 60 minutes) · ${severityFilteredFindings.length}`} dense className="mb-3">
          {detections.loading && !detections.data ? (
            <LoadingState label="Evaluating stored event evidence…" />
          ) : detections.error ? (
            <ErrorState error={detections.error} onRetry={() => void detections.refresh()} />
          ) : severityFilteredFindings.length === 0 ? (
            <EmptyState
              title={severityFilter.length ? 'No matching findings in this window' : 'No rule matches in the evaluation window'}
              message={severityFilter.length ? 'Change the severity filter to see other findings.' : 'The configured Sigma rules and correlation checks found no matching stored events in the last hour. This is not a claim that the endpoint is threat-free.'}
              icon={<Radar size={26} />}
            />
          ) : (
            <div className="space-y-2 p-3">
              {severityFilteredFindings.map((finding) => (
                <DetectionRow key={finding.alert_uid} finding={finding} />
              ))}
            </div>
          )}
        </Panel>

        {/* Endpoint status row */}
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
                  message="No collector has registered via heartbeat. Deploy the PowerShell collector on the Windows 11 lab VM (collector/install-collector.ps1) to begin live streaming."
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
                        c.status === 'healthy' ? 'bg-green-400' : c.status === 'offline' ? 'bg-red-400' : 'bg-yellow-400'
                      }`}
                    />
                    <div>
                      <div className="text-[13px] font-medium text-slate-200">{c.host}</div>
                      <div className="text-[11px] text-slate-500">
                        {c.collector_id} · v{c.collector_version}
                        {c.resource_usage?.last_successful_tx_utc && ` · sent ${fmtRelative(c.resource_usage.last_successful_tx_utc)}`}
                      </div>
                    </div>
                  </div>
                  <div className="text-right text-[11px] text-slate-400">
                    <div>lag {fmtNum(c.total_lag_events)} events</div>
                    <div className="text-slate-500">seen {fmtRelative(c.last_seen_utc)}</div>
                  </div>
                </div>
                <div className="flex flex-wrap gap-1.5 border-t border-[#232836] px-3 py-2">
                  {c.channels.map((ch) => (
                    <span key={ch.channel} className="rounded bg-[#171b24] px-1.5 py-0.5 text-[10.5px] text-slate-400 ring-1 ring-[#232836]">
                      {ch.channel}
                      {ch.lag_events != null && ` · +${ch.lag_events}`}
                    </span>
                  ))}
                </div>
              </Panel>
            ))
          )}
        </div>

        {(collectors.data?.length ?? 0) > 0 && (
          <div className="mb-3 grid grid-cols-1 gap-3 md:grid-cols-2">
            {collectors.data!.map((collector) => (
              <Panel key={`${collector.collector_id}-network`} title={`Network event sources · ${collector.host}`} dense>
                <div className="p-3">
                  <NetworkSourceStatus collector={collector} />
                </div>
              </Panel>
            ))}
          </div>
        )}

        {/* Smart Unified Filtering */}
        {showFilters && (
          <Panel title="Smart stream filters" className="mb-3" dense>
            <SmartFilterBar
              module="monitoring"
              placeholder='Filter live events using plain language or exact IDs (e.g. "failed logins last hour", EID 4688, host:win11, powershell.exe)…'
              values={smartFilters}
              onChange={setSmartFilters}
              onClearAll={() => {
                setSmartFilters({ rawQuery: '', windowMinutes: 1440 })
                setChannelFilter('')
                setProviderFilter('')
                setSourceFilter('')
              }}
              showTimeControls={true}
              severityOptions={[
                { value: 'critical', label: 'Critical' },
                { value: 'high', label: 'High' },
                { value: 'medium', label: 'Medium' },
                { value: 'low', label: 'Low' },
                { value: 'informational', label: 'Info' },
              ]}
              extraControls={
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Channel filter"
                    value={channelFilter}
                    onChange={(e) => setChannelFilter(e.target.value)}
                    className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-[11px] text-slate-300"
                  >
                    <option value="">All channels</option>
                    {channelOptions.map((ch) => (
                      <option key={ch} value={ch}>
                        {ch}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Provider filter"
                    value={providerFilter}
                    onChange={(e) => setProviderFilter(e.target.value)}
                    className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-[11px] text-slate-300"
                  >
                    <option value="">All providers</option>
                    {providerOptions.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Source filter"
                    value={sourceFilter}
                    onChange={(e) => setSourceFilter(e.target.value)}
                    className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-[11px] text-slate-300"
                  >
                    <option value="">All sources</option>
                    <option value="collector">Collector</option>
                    <option value="upload">Upload</option>
                    <option value="wazuh">Wazuh</option>
                  </select>
                </div>
              }
            />
          </Panel>
        )}

        {/* Incoming Event Stream with Volume Control, Pagination & Inline Read More */}
        <Panel
          title="Incoming event stream"
          actions={
            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="text-slate-400">
                Showing <strong className="text-slate-200">{fmtNum(events.length)}</strong> of{' '}
                <strong className="text-slate-200">{fmtNum(totalMatching)}</strong> matching ·{' '}
                <span className="text-slate-500">{fmtNum(totalStored || summary.data?.total_events || 0)} total stored</span>
              </span>
              <label className="flex items-center gap-1 text-slate-500">
                Display:
                <select
                  aria-label="Event display limit"
                  value={PRESET_LIMITS.includes(displayLimit as (typeof PRESET_LIMITS)[number]) ? displayLimit : 'custom'}
                  onChange={(e) => {
                    const val = e.target.value
                    if (val !== 'custom') {
                      const num = Number(val)
                      setDisplayLimit(num)
                      setCustomLimitText(String(num))
                    }
                  }}
                  className="rounded border border-[#2a3040] bg-[#0f1218] px-1.5 py-0.5 text-[11px] text-slate-200"
                >
                  {PRESET_LIMITS.map((n) => (
                    <option key={n} value={n}>
                      {n} events
                    </option>
                  ))}
                  {!PRESET_LIMITS.includes(displayLimit as (typeof PRESET_LIMITS)[number]) && (
                    <option value="custom">{displayLimit} (custom)</option>
                  )}
                </select>
              </label>
              <div className="flex items-center gap-1">
                <input
                  aria-label="Custom display limit"
                  type="number"
                  min={10}
                  max={500}
                  value={customLimitText}
                  onChange={(e) => setCustomLimitText(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') applyCustomLimit()
                  }}
                  className="w-14 rounded border border-[#2a3040] bg-[#0f1218] px-1.5 py-0.5 text-[11px] text-slate-200"
                />
                <button
                  type="button"
                  onClick={applyCustomLimit}
                  className="rounded border border-[#2a3040] bg-[#171b24] px-1.5 py-0.5 text-[10.5px] text-slate-300 hover:border-[#7c6cf6]"
                >
                  Set
                </button>
              </div>
            </div>
          }
          dense
        >
          {pendingLive.length > 0 && (
            <div className="flex items-center justify-between border-b border-[#3d366d] bg-[#1c1836] px-3 py-1.5 text-[11px] text-[#d0c9ff]">
              <span>
                {pendingLive.length} new incoming event{pendingLive.length === 1 ? '' : 's'} paused while you inspect records
              </span>
              <button
                type="button"
                onClick={jumpToNewest}
                className="inline-flex items-center gap-1 rounded bg-[#51469a] px-2.5 py-0.5 text-[10.5px] font-medium text-white hover:bg-[#6255b5]"
              >
                <ArrowUp size={11} /> Jump to newest
              </button>
            </div>
          )}

          {loadingEvents && events.length === 0 ? (
            <LoadingState label="Loading stored events…" />
          ) : eventLoadError && events.length === 0 ? (
            <ErrorState error={eventLoadError} onRetry={() => setSmartFilters({ ...smartFilters })} />
          ) : events.length === 0 ? (
            <EmptyState
              title="No matching events found for these filters."
              message="Adjust or clear your active filters to view stored or incoming Windows events."
              icon={<Radar size={28} />}
            />
          ) : (
            <div ref={streamBoxRef} className="max-h-[640px] overflow-auto">
              <div className="divide-y divide-[#1c212c]">
                {events.map((event) => {
                  const isExpanded = Boolean(expandedUids[event.event_uid])
                  const linkedFindings = findingByEventUid.get(event.event_uid) ?? []
                  const highestSeverity = linkedFindings[0]?.severity
                  const detail = eventDetails[event.event_uid]
                  const detailLoading = Boolean(loadingDetailUid[event.event_uid])
                  const detailError = detailErrorUid[event.event_uid]

                  return (
                    <div key={event.event_uid} className="transition-colors hover:bg-[#151922]/70">
                      {/* Collapsed Summary Row */}
                      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[11.5px]">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded border border-[#2a3040] bg-[#0f1218] px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-[#c1b8ff]">
                              EID {event.event_id}
                            </span>
                            {highestSeverity ? (
                              <SeverityBadge severity={highestSeverity} />
                            ) : (
                              <span className="rounded border border-[#252b39] bg-[#0f1218] px-1.5 py-0.5 text-[10px] text-slate-400">
                                Normalized
                              </span>
                            )}
                            <span className="font-medium text-slate-200">{event.host}</span>
                            <span className="text-slate-400">{event.channel}</span>
                            {event.provider && <span className="text-slate-500">· {event.provider}</span>}
                            <span className="tabular text-[10.5px] text-slate-500">
                              · {fmtTimeShort(event.event_time_utc)}
                            </span>
                          </div>
                          <div className="truncate text-[11.5px] text-slate-300">
                            {event.short_description}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => void toggleExpand(event)}
                          aria-expanded={isExpanded}
                          className="inline-flex shrink-0 items-center gap-1 rounded border border-[#2a3040] bg-[#171b24] px-2.5 py-1 text-[11px] text-slate-200 hover:border-[#7c6cf6]"
                        >
                          {isExpanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                          {isExpanded ? 'Hide details' : 'Read More'}
                        </button>
                      </div>

                      {/* Expanded Inline Detail Panel */}
                      {isExpanded && (
                        <div className="border-t border-[#232836] bg-[#0d1015] px-4 py-3 text-[11.5px]">
                          {detailLoading && !detail ? (
                            <div className="flex items-center gap-2 py-2 text-slate-400">
                              <Loader2 size={14} className="animate-spin" /> Loading full event XML and provenance…
                            </div>
                          ) : detailError && !detail ? (
                            <div className="text-red-300">Failed to load full event: {detailError}</div>
                          ) : (
                            <ExpandedEventInline
                              compact={event}
                              full={detail ?? null}
                              linkedFindings={linkedFindings}
                            />
                          )}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          )}

          {nextCursor && (
            <div className="flex items-center justify-between border-t border-[#232836] px-3 py-2.5">
              <span className="text-[11px] text-slate-500">
                Loaded {fmtNum(events.length)} of {fmtNum(totalMatching)} matching events
              </span>
              <button
                type="button"
                disabled={loadingMore}
                onClick={() => void loadMore()}
                className="inline-flex items-center gap-1.5 rounded border border-[#30364a] bg-[#171b24] px-3 py-1 text-[11.5px] text-slate-200 hover:border-[#7c6cf6] disabled:opacity-50"
              >
                {loadingMore && <Loader2 size={12} className="animate-spin" />}
                {loadingMore ? 'Loading…' : `Load More (${displayLimit})`}
              </button>
            </div>
          )}
        </Panel>

        {/* Quarantine review */}
        <div className="mt-3">
          <Panel title="Quarantined raw events (analyst review)" dense>
            {quarantined.loading && !quarantined.data ? (
              <LoadingState label="Loading quarantine…" />
            ) : quarantined.error ? (
              <ErrorState error={quarantined.error} onRetry={() => void quarantined.refresh()} />
            ) : (quarantined.data?.length ?? 0) === 0 ? (
              <EmptyState
                title="Quarantine is empty"
                message="Raw collector payloads that fail normalization (malformed XML, channel/record mismatch) are quarantined by the backend and listed here for review. Nothing is quarantined currently."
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
            Original raw payload (untrusted — displayed as text only)
          </h4>
          <pre className="max-h-[50vh] overflow-auto whitespace-pre-wrap break-all rounded border border-[#232836] bg-[#0d1015] p-2.5 font-mono text-[11px] leading-relaxed text-slate-400">
            {selectedQuarantined.raw_payload}
          </pre>
        </Drawer>
      )}
    </>
  )
}

function ExpandedEventInline({
  compact,
  full,
  linkedFindings,
}: {
  compact: CompactEvent
  full: NormalizedEvent | null
  linkedFindings: DetectionFinding[]
}) {
  const data = full?.data ?? compact.data_preview
  const str = (...keys: string[]) => {
    for (const k of keys) {
      const v = data[k]
      if (typeof v === 'string' && v.trim() && v.trim() !== '-') return v.trim()
      if (typeof v === 'number') return String(v)
    }
    return null
  }
  const messageText = str('message') ?? compact.short_description
  const cmdLine = str('command_line', 'process_command_line')
  const parentCmd = str('parent_command_line')
  const srcIp = str('source_ip', 'source_ip_address', 'source_address', 'src_ip', 'ip_address')
  const srcPort = str('source_port', 'src_port')
  const dstIp = str('destination_ip', 'destination_ip_address', 'destination_address', 'dest_ip')
  const dstPort = str('destination_port', 'dest_port', 'dst_port')
  const protocol = str('protocol', 'protocol_name')

  return (
    <div className="space-y-3">
      <div className="rounded border border-[#232836] bg-[#12151c] p-2.5">
        <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Full Event Message</div>
        <div className="mt-1 whitespace-pre-wrap text-[12px] text-slate-200">{messageText}</div>
      </div>

      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
        <div className="rounded border border-[#232836] bg-[#12151c] p-2.5">
          <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Identity &amp; Provenance
          </div>
          <dl className="space-y-1 text-[11px]">
            <div><dt className="inline text-slate-500">EventRecordID: </dt><dd className="inline font-mono text-slate-300">{compact.record_id}</dd></div>
            <div><dt className="inline text-slate-500">Event UID: </dt><dd className="inline break-all font-mono text-[10px] text-slate-400">{compact.event_uid}</dd></div>
            <div><dt className="inline text-slate-500">User: </dt><dd className="inline text-slate-300">{compact.user ?? '—'}</dd></div>
            <div><dt className="inline text-slate-500">SID: </dt><dd className="inline font-mono text-slate-300">{compact.sid ?? '—'}</dd></div>
            <div><dt className="inline text-slate-500">Ingested: </dt><dd className="inline text-slate-300">{fmtUtc(compact.ingested_at_utc)}</dd></div>
            <div><dt className="inline text-slate-500">Collector batch: </dt><dd className="inline font-mono text-slate-400">{compact.ingest_batch_id ?? compact.source}</dd></div>
          </dl>
        </div>

        <div className="rounded border border-[#232836] bg-[#12151c] p-2.5">
          <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Process &amp; Parent Process
          </div>
          <dl className="space-y-1 text-[11px]">
            <div><dt className="inline text-slate-500">Process: </dt><dd className="inline break-all font-mono text-slate-200">{compact.process ?? '—'}</dd></div>
            {cmdLine && <div><dt className="inline text-slate-500">Command line: </dt><dd className="inline break-all font-mono text-amber-200">{cmdLine}</dd></div>}
            <div><dt className="inline text-slate-500">Parent process: </dt><dd className="inline break-all font-mono text-slate-300">{compact.parent_process ?? '—'}</dd></div>
            {parentCmd && <div><dt className="inline text-slate-500">Parent cmd: </dt><dd className="inline break-all font-mono text-slate-400">{parentCmd}</dd></div>}
          </dl>
        </div>

        <div className="rounded border border-[#232836] bg-[#12151c] p-2.5">
          <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Network &amp; Detections
          </div>
          <dl className="space-y-1 text-[11px]">
            <div><dt className="inline text-slate-500">Source: </dt><dd className="inline font-mono text-slate-300">{srcIp ? `${srcIp}${srcPort ? `:${srcPort}` : ''}` : '—'}</dd></div>
            <div><dt className="inline text-slate-500">Destination: </dt><dd className="inline font-mono text-slate-300">{dstIp ? `${dstIp}${dstPort ? `:${dstPort}` : ''}` : '—'}</dd></div>
            {protocol && <div><dt className="inline text-slate-500">Protocol: </dt><dd className="inline text-slate-300">{protocol}</dd></div>}
            {compact.domain && <div><dt className="inline text-slate-500">DNS query: </dt><dd className="inline font-mono text-slate-300">{compact.domain}</dd></div>}
            <div>
              <dt className="inline text-slate-500">Related detections: </dt>
              <dd className="inline text-slate-300">
                {linkedFindings.length ? (
                  <span className="inline-flex flex-wrap gap-1">
                    {linkedFindings.map((f) => (
                      <Link key={f.alert_uid} to="/findings" className="rounded border border-amber-400/30 bg-amber-400/10 px-1.5 py-0.5 text-[10px] text-amber-200 hover:underline">
                        {f.title}
                      </Link>
                    ))}
                  </span>
                ) : (
                  'None in current window'
                )}
              </dd>
            </div>
          </dl>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
        <div>
          <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Structured EventData
          </div>
          <pre className="max-h-52 overflow-auto rounded border border-[#232836] bg-[#12151c] p-2 font-mono text-[10.5px] text-slate-300">
            {JSON.stringify(data, null, 2)}
          </pre>
        </div>
        <div>
          <div className="mb-1 flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            <span>Original Raw XML</span>
            <Link to={`/investigation?event_uid=${encodeURIComponent(compact.event_uid)}`} className="text-[#aaa0fb] hover:underline">
              Open in Investigation →
            </Link>
          </div>
          <pre className="max-h-52 overflow-auto whitespace-pre-wrap break-all rounded border border-[#232836] bg-[#12151c] p-2 font-mono text-[10.5px] text-slate-400">
            {full?.raw ?? 'Loading raw XML…'}
          </pre>
        </div>
      </div>
    </div>
  )
}

function DetectionRow({ finding }: { finding: DetectionFinding }) {
  const tone =
    finding.severity === 'critical' || finding.severity === 'high'
      ? 'text-red-300 border-red-400/30 bg-red-400/10'
      : finding.severity === 'medium'
        ? 'text-amber-300 border-amber-400/30 bg-amber-400/10'
        : 'text-slate-300 border-slate-400/30 bg-slate-400/10'

  return (
    <article className="rounded border border-[#232836] bg-[#10131a] p-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${tone}`}>{finding.severity}</span>
          <span className="text-[12px] font-medium text-slate-200">{finding.title}</span>
          {finding.correlation && (
            <span className="rounded border border-violet-400/30 bg-violet-400/10 px-1.5 py-0.5 text-[10px] text-violet-300">
              correlated
            </span>
          )}
        </div>
        <span className="text-[10.5px] text-slate-500">
          {finding.host} · {fmtUtc(finding.last_seen_utc)}
        </span>
      </div>
      <div className="mt-1 text-[11px] text-slate-400">{finding.description}</div>
      <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-[10px] text-slate-500">
        <span>Rule: {finding.rule_id}</span>
        <span>Confidence: {Math.round(finding.confidence * 100)}%</span>
        <span>Matched events: {finding.event_uids.length}</span>
        {finding.tags.map((tag) => (
          <span key={tag}>{tag}</span>
        ))}
      </div>
    </article>
  )
}

function NetworkSourceStatus({ collector }: { collector: CollectorStatus }) {
  const sources = [
    ['DNS Client', 'Microsoft-Windows-DNS-Client/Operational'],
    ['Windows Firewall', 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'],
    ['Sysmon network events', 'Microsoft-Windows-Sysmon/Operational'],
  ] as const

  return (
    <div className="space-y-1.5 text-[11px] text-slate-400">
      {sources.map(([label, channelName]) => {
        const channel = collector.channels.find((entry) => entry.channel === channelName)
        return (
          <div key={channelName} className="flex justify-between gap-3">
            <span>{label}</span>
            <span className={channel ? 'text-slate-300' : 'text-yellow-300'}>
              {channel
                ? channel.last_record_id > 0
                  ? `configured · record ${fmtNum(channel.last_record_id)}`
                  : 'configured · no records reported'
                : 'not reported by collector'}
            </span>
          </div>
        )
      })}
      <p className="border-t border-[#232836] pt-1.5 text-[10px] text-slate-500">
        Event based network evidence only. Packet capture and continuous connection-table polling are not enabled.
      </p>
    </div>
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
        className="flex h-full w-[520px] max-w-[92vw] flex-col border-l border-[#232836] bg-[#12151c] shadow-2xl"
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

export { EVENT_CLASSIFICATION }
