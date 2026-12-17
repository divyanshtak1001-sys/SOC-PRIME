// API client — wired to implemented FastAPI control-plane endpoints (api/main.py):
//   GET  /api/v1/health
//   GET  /api/v1/events
//   GET  /api/v1/events/summary
//   GET  /api/v1/events/{event_uid}
//   GET  /api/v1/stream (SSE)
//   GET  /api/v1/collectors
//   GET  /api/v1/collectors/quarantined
// All requests go through the Vite dev proxy (/api -> http://127.0.0.1:8000).
// NOTE: POST /api/v1/ingest/* and /collectors/* push routes require the collector
// bearer token and are intentionally NOT called from the browser (no secrets in UI).

import type {
  AssistantResponse,
  AssistantStatus,
  AssistantContext,
  AlertItem,
  AttackGraphData,
  AttackGraphEvidenceResponse,
  CollectorStatus,
  CompactEventSearchResponse,
  DetectionAnalyticsResponse,
  DetectionFinding,
  FindingPage,
  EventSearchResponse,
  EventSummaryResponse,
  HealthResponse,
  NormalizedEvent,
  QuarantinedEvent,
  ReportSummary,
  SearchParseResponse,
  SearchSuggestionsResponse,
  ThreatCaseItem,
} from './types'

const BASE = '/api/v1'

export class ApiError extends Error {
  status?: number
  constructor(message: string, status?: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response
  try {
    res = await fetch(BASE + path, {
      headers: { Accept: 'application/json' },
      ...init,
    })
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err
    }
    throw new ApiError('Backend unreachable — is the control-plane API running on 127.0.0.1:8000?')
  }
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`
    try {
      const body = await res.json()
      if (body?.detail) {
        detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)
      }
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(detail, res.status)
  }
  return res.json() as Promise<T>
}

export interface EventQueryParams {
  host?: string
  host_contains?: string
  channel?: string
  channels?: string
  provider?: string
  event_id?: number
  event_ids?: string
  sid?: string
  user?: string
  source?: string
  sources?: string
  process?: string
  ip?: string
  domain?: string
  file_hash?: string
  search?: string
  start_time?: string
  end_time?: string
  cursor?: string
  limit?: number
}

function buildEventQs(params: EventQueryParams): string {
  const qs = new URLSearchParams()
  if (params.host) qs.set('host', params.host)
  if (params.host_contains) qs.set('host_contains', params.host_contains)
  if (params.channel) qs.set('channel', params.channel)
  if (params.channels) qs.set('channels', params.channels)
  if (params.provider) qs.set('provider', params.provider)
  if (params.event_id != null) qs.set('event_id', String(params.event_id))
  if (params.event_ids) qs.set('event_ids', params.event_ids)
  if (params.sid) qs.set('sid', params.sid)
  if (params.user) qs.set('user', params.user)
  if (params.source) qs.set('source', params.source)
  if (params.sources) qs.set('sources', params.sources)
  if (params.process) qs.set('process', params.process)
  if (params.ip) qs.set('ip', params.ip)
  if (params.domain) qs.set('domain', params.domain)
  if (params.file_hash) qs.set('file_hash', params.file_hash)
  if (params.search) qs.set('search', params.search)
  if (params.start_time) qs.set('start_time', params.start_time)
  if (params.end_time) qs.set('end_time', params.end_time)
  if (params.cursor) qs.set('cursor', params.cursor)
  if (params.limit != null) qs.set('limit', String(params.limit))
  return qs.toString()
}

export const api = {
  health: () => request<HealthResponse>('/health'),

  assistantStatus: () => request<AssistantStatus>('/assistant/status'),
  assistantContext: (page: string) => request<AssistantContext>(`/assistant/context?page=${encodeURIComponent(page)}`),

  listCollectors: () => request<CollectorStatus[]>('/collectors'),

  listQuarantined: (limit = 100) =>
    request<QuarantinedEvent[]>(`/collectors/quarantined?limit=${limit}`),

  eventsSummary: (recentMinutes = 15) =>
    request<EventSummaryResponse>(`/events/summary?recent_minutes=${recentMinutes}`),

  detections: (windowMinutes = 60) =>
    request<DetectionFinding[]>(`/detections?window_minutes=${windowMinutes}`),

  parseSearch: (query: string, module = 'all', signal?: AbortSignal) =>
    request<SearchParseResponse>('/search/parse', {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ query, module }),
      signal,
    }),

  searchSuggestions: (module = 'all', q = '', signal?: AbortSignal) => {
    const qs = new URLSearchParams({ module })
    if (q) qs.set('q', q)
    return request<SearchSuggestionsResponse>(`/search/suggestions?${qs}`, { signal })
  },

  findings: (
    windowMinutes = 60,
    search = '',
    severity = '',
    limit = 100,
    cursor?: string,
    extra: {
      host?: string
      host_contains?: string
      severities?: string
      status?: string
      statuses?: string
      rule_id?: string
      mitre?: string
      min_confidence?: number
      start_time?: string
      end_time?: string
    } = {},
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams({ window_minutes: String(windowMinutes), limit: String(limit) })
    if (search) qs.set('search', search)
    if (severity) qs.set('severity', severity)
    if (cursor) qs.set('cursor', cursor)
    if (extra.host) qs.set('host', extra.host)
    if (extra.host_contains) qs.set('host_contains', extra.host_contains)
    if (extra.severities) qs.set('severities', extra.severities)
    if (extra.status) qs.set('status', extra.status)
    if (extra.statuses) qs.set('statuses', extra.statuses)
    if (extra.rule_id) qs.set('rule_id', extra.rule_id)
    if (extra.mitre) qs.set('mitre', extra.mitre)
    if (extra.min_confidence != null) qs.set('min_confidence', String(extra.min_confidence))
    if (extra.start_time) qs.set('start_time', extra.start_time)
    if (extra.end_time) qs.set('end_time', extra.end_time)
    return request<FindingPage>(`/findings?${qs}`, { signal })
  },

  alerts: (
    windowMinutes = 1440,
    params: {
      status?: string
      statuses?: string
      severity?: string
      severities?: string
      host?: string
      rule_id?: string
      case_id?: string
      verdict?: string
      mitre?: string
      start_time?: string
      end_time?: string
      search?: string
      limit?: number
    } = {},
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams({ window_minutes: String(windowMinutes) })
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v))
    })
    return request<AlertItem[]>(`/alerts?${qs}`, { signal })
  },

  setAlertStatus: (uid: string, status: AlertItem['status']) => request<AlertItem>(`/alerts/${encodeURIComponent(uid)}`, {
    method: 'PATCH', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: JSON.stringify({ status }),
  }),
  setAlertFeedback: (uid: string, verdict: AlertItem['verdict']) => request<AlertItem>(`/alerts/${encodeURIComponent(uid)}/feedback`, {
    method: 'PATCH', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: JSON.stringify({ verdict }),
  }),
  cases: (
    windowMinutes = 10080,
    params: {
      status?: string
      statuses?: string
      severity?: string
      severities?: string
      host?: string
      mitre?: string
      search?: string
      start_time?: string
      end_time?: string
      limit?: number
    } = {},
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams({ window_minutes: String(windowMinutes) })
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v))
    })
    return request<ThreatCaseItem[]>(`/cases?${qs}`, { signal })
  },
  setCaseStatus: (id: string, status: ThreatCaseItem['status'], note?: string) => request<ThreatCaseItem>(`/cases/${encodeURIComponent(id)}`, {
    method: 'PATCH', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: JSON.stringify({ status, note }),
  }),
  attackGraph: (
    windowMinutes = 1440,
    params: {
      host?: string
      search?: string
      state?: string
      focus_node_id?: string
      start_time?: string
      end_time?: string
      max_nodes?: number
    } = {},
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams({ window_minutes: String(windowMinutes) })
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v))
    })
    return request<AttackGraphData>(`/attack-graph?${qs}`, { signal })
  },
  attackGraphEvidence: (uids: string[], signal?: AbortSignal) =>
    request<AttackGraphEvidenceResponse>(
      `/attack-graph/evidence?uids=${encodeURIComponent(uids.slice(0, 50).join(','))}`,
      { signal },
    ),
  detectionAnalytics: (
    windowMinutes = 60,
    params: { host?: string; severity?: string; rule_id?: string; mitre?: string; start_time?: string; end_time?: string } = {},
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams({ window_minutes: String(windowMinutes) })
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v))
    })
    return request<DetectionAnalyticsResponse>(`/detections/analytics?${qs}`, { signal })
  },
  reports: (
    params: { search?: string; report_type?: string; host?: string; start_time?: string; end_time?: string; limit?: number } = {},
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v))
    })
    const query = qs.toString()
    return request<ReportSummary[]>(`/reports${query ? `?${query}` : ''}`, { signal })
  },
  createReport: (
    report_type: string,
    window_minutes = 1440,
    host?: string,
    extra: { case_id?: string; finding_id?: string; start_time?: string; end_time?: string; title?: string } = {},
  ) => request<ReportSummary>('/reports', {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ report_type, window_minutes, host: host || undefined, ...extra }),
  }),
  getReport: (id: string) => request<Record<string, unknown>>(`/reports/${encodeURIComponent(id)}`),
  getReportPdf: async (id: string) => {
    let response: Response
    try {
      response = await fetch(`${BASE}/reports/${encodeURIComponent(id)}/export.pdf`, { headers: { Accept: 'application/pdf' } })
    } catch {
      throw new ApiError('Backend unreachable while exporting the report.')
    }
    if (!response.ok) throw new ApiError(`${response.status} ${response.statusText}`, response.status)
    return response.blob()
  },

  investigate: (question: string, windowMinutes = 60, history: { role: 'user' | 'assistant'; text: string }[] = [], pageContext: Record<string, string | number | boolean | null> = {}) =>
    request<AssistantResponse>('/assistant/investigate', {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ question, window_minutes: windowMinutes, history: history.slice(-8), page_context: pageContext }),
    }),

  listEvents: (params: EventQueryParams = {}, signal?: AbortSignal) => {
    const query = buildEventQs(params)
    return request<EventSearchResponse>(`/events${query ? `?${query}` : ''}`, { signal })
  },

  listEventsCompact: (params: EventQueryParams = {}, signal?: AbortSignal) => {
    const query = buildEventQs(params)
    return request<CompactEventSearchResponse>(`/events/compact${query ? `?${query}` : ''}`, { signal })
  },

  getEvent: (eventUid: string, signal?: AbortSignal) =>
    request<NormalizedEvent>(`/events/${encodeURIComponent(eventUid)}`, { signal }),

  streamUrl: (since?: string) =>
    `${BASE}/stream${since ? `?since=${encodeURIComponent(since)}` : ''}`,
}
