import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Activity,
  Box,
  ChevronDown,
  ChevronRight,
  CircleHelp,
  Cpu,
  Expand,
  ExternalLink,
  File,
  Fingerprint,
  Globe2,
  GitBranch,
  HardDrive,
  Loader2,
  Maximize,
  Network,
  Minus,
  Plus,
  RefreshCw,
  RotateCcw,
  ScrollText,
  Server,
  ShieldAlert,
  Siren,
  UserRound,
  X,
} from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { SmartFilterBar, type SmartFilterValues } from '../components/SmartFilterBar'
import { EmptyState, ErrorState, Panel, SeverityBadge, StatusBadge } from '../components/ui'
import { fmtTimeShort, fmtUtc } from '../lib/format'
import { ApiError, api } from '../lib/api'
import { useApi } from '../lib/hooks'
import {
  GRAPH_NODE_HEIGHT,
  GRAPH_NODE_WIDTH,
  layoutAttackGraph,
  projectAttackGraph,
  type DisplayGraphEdge,
  type GraphEventRecord,
  type DisplayGraphNode,
} from '../lib/attackGraph'
import type {
  AttackGraphData,
  AttackGraphEdge,
  AttackGraphEvidenceResponse,
  AttackGraphNode,
  CompactEvent,
  NormalizedEvent,
} from '../lib/types'

export type ActivityState = 'observed' | 'suspicious' | 'confirmed' | 'unknown'
export type GraphNodeType = AttackGraphNode['type']
export type GraphNode = AttackGraphNode
export type GraphEdge = AttackGraphEdge

const NODE_COLORS: Record<ActivityState, { fill: string; stroke: string; text: string }> = {
  observed: { fill: '#1e3a5f', stroke: '#3b82f6', text: '#93c5fd' },
  suspicious: { fill: '#4a2a10', stroke: '#f97316', text: '#fdba74' },
  confirmed: { fill: '#4a1214', stroke: '#ef4444', text: '#fca5a5' },
  unknown: { fill: '#23262e', stroke: '#64748b', text: '#cbd5e1' },
}

const EDGE_COLORS: Record<ActivityState, string> = {
  observed: '#3b82f6',
  suspicious: '#f97316',
  confirmed: '#ef4444',
  unknown: '#64748b',
}

const TYPE_LABEL: Record<string, string> = {
  user: 'User account',
  process: 'Process',
  file: 'File',
  hash: 'File hash',
  registry: 'Registry',
  network: 'IP / Network',
  remote_host: 'Remote host',
  host: 'Host',
  domain: 'Domain / DNS',
  alert: 'Alert / Finding',
  incident: 'Threat case',
  event: 'Security event',
}

const ORIGIN_LABEL: Record<string, string> = {
  directly_observed: 'Directly observed',
  deterministic_rule_match: 'Deterministic rule match',
  deterministic_correlation: 'Deterministically correlated',
  ai_inferred: 'AI-inferred relationship',
}

const TYPE_STYLE: Record<string, { color: string; icon: typeof UserRound }> = {
  user: { color: '#a78bfa', icon: UserRound },
  process: { color: '#60a5fa', icon: Cpu },
  file: { color: '#fbbf24', icon: File },
  hash: { color: '#f59e0b', icon: Fingerprint },
  registry: { color: '#c084fc', icon: ScrollText },
  network: { color: '#34d399', icon: Network },
  remote_host: { color: '#2dd4bf', icon: Server },
  host: { color: '#38bdf8', icon: HardDrive },
  domain: { color: '#4ade80', icon: Globe2 },
  alert: { color: '#fb7185', icon: ShieldAlert },
  incident: { color: '#f87171', icon: Siren },
  event: { color: '#cbd5e1', icon: Activity },
}

function displayNodeLabel(node: AttackGraphNode): string {
  return node.type === 'network' && ['-', '—', 'unknown'].includes(node.label.trim().toLowerCase())
    ? 'IP not recorded'
    : node.label
}

function eventValue(data: Record<string, unknown>, names: string[]): string | null {
  const wanted = new Set(names.map((name) => name.toLowerCase().replace(/[^a-z0-9]/g, '')))
  for (const [key, value] of Object.entries(data)) {
    if (!wanted.has(key.toLowerCase().replace(/[^a-z0-9]/g, ''))) continue
    if (typeof value !== 'string' && typeof value !== 'number') continue
    const text = String(value).trim()
    if (text && !['-', '—', 'unknown', 'n/a'].includes(text.toLowerCase())) return text
  }
  return null
}

function toCompactEvent(event: NormalizedEvent): CompactEvent {
  const targetUser = eventValue(event.data, ['target_user_name', 'target_username'])
  const subjectUser = eventValue(event.data, ['subject_user_name', 'subject_username', 'user', 'username'])
  const process = eventValue(event.data, ['new_process_name', 'process_name', 'image'])
  const logonType = eventValue(event.data, ['logon_type'])
  const networkAddress = eventValue(event.data, ['remote_address', 'ip_address', 'destination_ip'])
  const objectName = eventValue(event.data, ['object_name', 'file_name'])
  const summary = eventValue(event.data, ['message', 'description', 'event_description'])
    ?? [
      targetUser ? `Target user: ${targetUser}` : null,
      subjectUser ? `Subject user: ${subjectUser}` : null,
      process ? `Process: ${process}` : null,
      logonType ? `Logon type: ${logonType}` : null,
      networkAddress ? `Network address: ${networkAddress}` : null,
      objectName ? `Object: ${objectName}` : null,
    ].filter((part): part is string => !!part).join(' · ')
  return {
    event_uid: event.event_uid,
    event_time_utc: event.event_time_utc,
    ingested_at_utc: event.ingested_at_utc,
    source: event.source,
    host: event.host,
    channel: event.channel,
    provider: event.provider,
    event_id: event.event_id,
    record_id: event.record_id,
    sid: event.sid,
    logon_type: event.logon_type,
    truncated: event.truncated,
    ingest_batch_id: event.ingest_batch_id,
    short_description: summary || `Windows event ${event.event_id}`,
    user: targetUser ?? subjectUser,
    process,
    parent_process: eventValue(event.data, ['parent_process_name', 'parent_image']),
    network_summary: eventValue(event.data, ['network_summary', 'remote_address', 'ip_address', 'destination_ip']),
    domain: eventValue(event.data, ['domain_name', 'query_name', 'domain']),
    file_hash: eventValue(event.data, ['hash', 'file_hash', 'sha256']),
    data_preview: event.data,
  }
}

function toGraphEventRecord(event: CompactEvent): GraphEventRecord {
  return {
    event_uid: event.event_uid,
    event_time_utc: event.event_time_utc,
    host: event.host,
    channel: event.channel,
    event_id: event.event_id,
    user: event.user,
    network_summary: event.network_summary,
  }
}

let graphEvidenceEndpointUnavailable = false
const graphEventCache = new Map<string, CompactEvent>()

function cacheGraphEvents(events: CompactEvent[]) {
  for (const event of events) graphEventCache.set(event.event_uid, event)
  while (graphEventCache.size > 500) {
    const oldestUid = graphEventCache.keys().next().value
    if (oldestUid === undefined) break
    graphEventCache.delete(oldestUid)
  }
}

async function getIndividualGraphEvents(uids: string[], signal: AbortSignal): Promise<CompactEvent[]> {
  const missingUids = uids.filter((uid) => !graphEventCache.has(uid))
  for (let index = 0; index < missingUids.length; index += 8) {
    const details = await Promise.all(
      missingUids.slice(index, index + 8).map((uid) => api.getEvent(uid, signal)),
    )
    cacheGraphEvents(details.map(toCompactEvent))
  }
  return uids.map((uid) => graphEventCache.get(uid)).filter((event): event is CompactEvent => !!event)
}

async function getGraphEvidence(uids: string[], signal: AbortSignal): Promise<AttackGraphEvidenceResponse> {
  const requestedUids = uids.slice(0, 50)
  const withEvidenceNotice = (response: AttackGraphEvidenceResponse): AttackGraphEvidenceResponse => {
    const returnedUids = new Set(response.events.map((event) => event.event_uid))
    const missingCount = requestedUids.filter((uid) => !returnedUids.has(uid)).length
    const notices = [
      response.fallback_notice,
      uids.length > requestedUids.length ? `Showing the first ${requestedUids.length} of ${uids.length} evidence references.` : undefined,
      missingCount > 0 ? `The backend returned no stored event record for ${missingCount} requested reference(s).` : undefined,
    ].filter((notice): notice is string => !!notice)
    return notices.length > 0 ? { ...response, fallback_notice: notices.join(' ') } : response
  }
  if (graphEvidenceEndpointUnavailable) {
    return withEvidenceNotice({
      events: await getIndividualGraphEvents(requestedUids, signal),
      related_alerts: [],
      related_cases: [],
      fallback_notice: 'This backend lacks batched graph-evidence lookup. Stored events were fetched individually; linked findings and cases may be incomplete.',
    })
  }
  try {
    const response = await api.attackGraphEvidence(requestedUids, signal)
    cacheGraphEvents(response.events)
    return withEvidenceNotice(response)
  } catch (error) {
    if (!(error instanceof ApiError) || error.status !== 404) throw error
    graphEvidenceEndpointUnavailable = true
  }
  return withEvidenceNotice({
    events: await getIndividualGraphEvents(requestedUids, signal),
    related_alerts: [],
    related_cases: [],
    fallback_notice: 'This backend lacks batched graph-evidence lookup. Stored events were fetched individually; linked findings and cases may be incomplete.',
  })
}

export default function AttackGraph() {
  const [smartFilters, setSmartFilters] = useState<SmartFilterValues>({
    rawQuery: '',
    windowMinutes: 60,
  })
  const [entityTypeFilter, setEntityTypeFilter] = useState<GraphNodeType | ''>('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [hostFilter, setHostFilter] = useState('')
  const [userFilter, setUserFilter] = useState('')
  const [ipFilter, setIpFilter] = useState('')
  const [eventTypeFilter, setEventTypeFilter] = useState('')
  const [groupEvents, setGroupEvents] = useState(true)
  const [timelineOpen, setTimelineOpen] = useState(true)
  const [legendOpen, setLegendOpen] = useState(true)
  const [hoveredId, setHoveredId] = useState('')
  const [focusNodeId, setFocusNodeId] = useState<string>('')
  const [selected, setSelected] = useState<DisplayGraphNode | DisplayGraphEdge | null>(null)
  const [zoom, setZoom] = useState(1)
  const [pan, setPan] = useState({ x: 24, y: 24 })
  const [hasInitialFit, setHasInitialFit] = useState(false)

  const [evidenceData, setEvidenceData] = useState<AttackGraphEvidenceResponse | null>(null)
  const [evidenceLoading, setEvidenceLoading] = useState(false)
  const [evidenceError, setEvidenceError] = useState<string | null>(null)
  const [timelineEvidence, setTimelineEvidence] = useState<GraphEventRecord[]>([])
  const [timelineEvidenceLoading, setTimelineEvidenceLoading] = useState(false)
  const [timelineEvidenceError, setTimelineEvidenceError] = useState<string | null>(null)

  const svgRef = useRef<SVGSVGElement>(null)
  const dragRef = useRef<{ x: number; y: number; px: number; py: number } | null>(null)
  const timelineEvidenceCache = useRef(new Map<string, GraphEventRecord>())

  const windowMinutes = smartFilters.windowMinutes ?? 60
  const searchTerm =
    smartFilters.search ||
    smartFilters.user ||
    smartFilters.process ||
    smartFilters.ip ||
    smartFilters.domain ||
    smartFilters.file_hash ||
    smartFilters.rule_id ||
    smartFilters.case_id ||
    smartFilters.alert_uid ||
    ''

  const graphQuery = useApi(
    () =>
      api.attackGraph(windowMinutes, {
        host: smartFilters.host || smartFilters.host_contains,
        search: searchTerm || undefined,
        focus_node_id: focusNodeId || undefined,
        start_time: smartFilters.start_time,
        end_time: smartFilters.end_time,
        max_nodes: 160,
      }),
    [
      windowMinutes,
      smartFilters.host,
      smartFilters.host_contains,
      searchTerm,
      focusNodeId,
      smartFilters.start_time,
      smartFilters.end_time,
    ],
    60000,
  )
  const graph = graphQuery.data as AttackGraphData | null
  const recordByUid = useMemo(
    () => new Map(timelineEvidence.map((event) => [event.event_uid, event])),
    [timelineEvidence],
  )

  useEffect(() => {
    if (!graph) return
    const uids = [...new Set(graph.nodes
      .filter((node) => node.type === 'event')
      .flatMap((node) => node.evidence_event_uids))]
    const missingUids = uids.filter((uid) => !timelineEvidenceCache.current.has(uid))
    setTimelineEvidence(uids
      .map((uid) => timelineEvidenceCache.current.get(uid))
      .filter((event): event is GraphEventRecord => !!event))
    setTimelineEvidenceError(null)
    if (missingUids.length === 0) {
      setTimelineEvidenceLoading(false)
      return
    }

    const controller = new AbortController()
    setTimelineEvidenceLoading(true)
    const batches: string[][] = []
    for (let index = 0; index < missingUids.length; index += 50) {
      batches.push(missingUids.slice(index, index + 50))
    }
    void (async () => {
      const records: GraphEventRecord[] = []
      for (const batch of batches) {
        const response = await getGraphEvidence(batch, controller.signal)
        records.push(...response.events.map(toGraphEventRecord))
      }
      return records
    })()
      .then((events) => {
        if (controller.signal.aborted) return
        for (const event of events) {
          timelineEvidenceCache.current.set(event.event_uid, event)
        }
        const notReturned = missingUids.filter((uid) => !timelineEvidenceCache.current.has(uid))
        setTimelineEvidence(uids
          .map((uid) => timelineEvidenceCache.current.get(uid))
          .filter((event): event is GraphEventRecord => !!event))
        if (notReturned.length > 0) {
          setTimelineEvidenceError(`Backend returned no stored event record for ${notReturned.length} graph event reference(s).`)
        }
        setTimelineEvidenceLoading(false)
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return
        setTimelineEvidenceError(error instanceof Error ? error.message : String(error))
        setTimelineEvidenceLoading(false)
      })
    return () => controller.abort()
  }, [graph])

  // Load actual supporting event records whenever a node or edge is selected
  useEffect(() => {
    if (!selected) {
      setEvidenceData(null)
      setEvidenceError(null)
      return
    }
    const uids = selected.evidence_event_uids ?? []
    if (uids.length === 0) {
      setEvidenceData({ events: [], related_alerts: [], related_cases: [] })
      return
    }
    const ctrl = new AbortController()
    setEvidenceLoading(true)
    setEvidenceError(null)
    void getGraphEvidence(uids, ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return
        setEvidenceData(res)
        setEvidenceLoading(false)
      })
      .catch((err: unknown) => {
        if (ctrl.signal.aborted) return
        if (err instanceof DOMException && err.name === 'AbortError') return
        setEvidenceError(err instanceof Error ? err.message : String(err))
        setEvidenceLoading(false)
      })
    return () => ctrl.abort()
  }, [selected])

  const filtered = useMemo(() => {
    if (!graph) return null
    const fromMs = smartFilters.start_time ? Date.parse(smartFilters.start_time) : Number.NaN
    const toMs = smartFilters.end_time ? Date.parse(smartFilters.end_time) : Number.NaN
    const nodeInTimeRange = (node: AttackGraphNode) => {
      const start = Date.parse(node.first_seen_utc)
      const end = Date.parse(node.last_seen_utc)
      return (Number.isNaN(fromMs) || Number.isNaN(end) || end >= fromMs) &&
        (Number.isNaN(toMs) || Number.isNaN(start) || start <= toMs)
    }
    const edgeInTimeRange = (edge: AttackGraphEdge) => {
      const ts = Date.parse(edge.timestamp_utc)
      return (Number.isNaN(fromMs) || Number.isNaN(ts) || ts >= fromMs) &&
        (Number.isNaN(toMs) || Number.isNaN(ts) || ts <= toMs)
    }
    const predicates: Array<(node: AttackGraphNode) => boolean> = []
    if (entityTypeFilter) predicates.push((node) => node.type === entityTypeFilter)
    if (severityFilter) predicates.push((node) =>
      node.state === severityFilter || node.metadata.severity?.toLowerCase() === severityFilter.toLowerCase(),
    )
    if (hostFilter) predicates.push((node) =>
      (node.type === 'host' && node.label === hostFilter) ||
      node.metadata.host?.toLowerCase() === hostFilter.toLowerCase() ||
      node.evidence_event_uids.some((uid) => recordByUid.get(uid)?.host.toLowerCase() === hostFilter.toLowerCase()),
    )
    if (userFilter) predicates.push((node) =>
      (node.type === 'user' && node.label === userFilter) ||
      node.metadata.user?.toLowerCase() === userFilter.toLowerCase() ||
      node.metadata.username?.toLowerCase() === userFilter.toLowerCase() ||
      node.evidence_event_uids.some((uid) => recordByUid.get(uid)?.user?.toLowerCase() === userFilter.toLowerCase()),
    )
    if (ipFilter) predicates.push((node) =>
      (node.type === 'network' && node.label === ipFilter) ||
      node.metadata.ip?.toLowerCase() === ipFilter.toLowerCase() ||
      node.metadata.remote_ip?.toLowerCase() === ipFilter.toLowerCase() ||
      node.evidence_event_uids.some((uid) => recordByUid.get(uid)?.network_summary?.toLowerCase() === ipFilter.toLowerCase()),
    )
    if (eventTypeFilter) predicates.push((node) =>
      node.type === 'event' && (
        `${node.metadata.event_id ?? 'unknown'} · ${node.metadata.channel ?? 'unknown channel'}` === eventTypeFilter ||
        node.evidence_event_uids.some((uid) => {
          const event = recordByUid.get(uid)
          return event && `${event.event_id} · ${event.channel}` === eventTypeFilter
        })
      ),
    )

    const matchingNodes = graph.nodes.filter((node) =>
      nodeInTimeRange(node) && predicates.every((predicate) => predicate(node)),
    )
    const seedIds = new Set(matchingNodes.map((node) => node.id))
    const visibleIds = new Set(seedIds)
    for (const edge of graph.edges) {
      if (!edgeInTimeRange(edge)) continue
      if (seedIds.has(edge.source)) visibleIds.add(edge.target)
      if (seedIds.has(edge.target)) visibleIds.add(edge.source)
    }
    const edges = graph.edges.filter((edge) =>
      edgeInTimeRange(edge) && visibleIds.has(edge.source) && visibleIds.has(edge.target),
    )
    const nodes = graph.nodes.filter((node) => visibleIds.has(node.id) && nodeInTimeRange(node))
    return { nodes, edges }
  }, [
    graph,
    recordByUid,
    entityTypeFilter,
    severityFilter,
    hostFilter,
    userFilter,
    ipFilter,
    eventTypeFilter,
    smartFilters.start_time,
    smartFilters.end_time,
  ])

  const projected = useMemo(
    () => graph && filtered
      ? projectAttackGraph({ ...graph, nodes: filtered.nodes, edges: filtered.edges }, groupEvents, recordByUid)
      : null,
    [graph, filtered, groupEvents, recordByUid],
  )
  const nodeMap = useMemo(
    () => new Map((projected?.nodes ?? []).map((node) => [node.id, node])),
    [projected],
  )
  const laid = useMemo(
    () => projected ? layoutAttackGraph(projected.nodes, projected.edges) : null,
    [projected],
  )
  const facetOptions = useMemo(() => {
    const nodes = graph?.nodes ?? []
    const uniqueValues = (values: Array<string | undefined>) =>
      [...new Set(values.filter((value): value is string => !!value))].sort((a, b) => a.localeCompare(b))
    return {
      hosts: uniqueValues(nodes.flatMap((node) => [
        node.type === 'host' ? node.label : undefined,
        node.metadata.host,
        ...node.evidence_event_uids.map((uid) => recordByUid.get(uid)?.host),
      ])),
      users: uniqueValues(nodes.flatMap((node) => [
        node.type === 'user' ? node.label : undefined,
        node.metadata.user,
        node.metadata.username,
        ...node.evidence_event_uids.map((uid) => recordByUid.get(uid)?.user ?? undefined),
      ])),
      ips: uniqueValues(nodes.flatMap((node) => [
        node.type === 'network' ? node.label : undefined,
        node.metadata.ip,
        node.metadata.remote_ip,
      ])).filter((value) => !['-', '—', 'unknown'].includes(value.toLowerCase())),
      eventTypes: uniqueValues(nodes
        .filter((node) => node.type === 'event')
        .flatMap((node) => node.evidence_event_uids.map((uid) => {
          const event = recordByUid.get(uid)
          return event
            ? `${event.event_id} · ${event.channel}`
            : `${node.metadata.event_id ?? 'unknown'} · ${node.metadata.channel ?? 'unknown channel'}`
        }))),
      severities: uniqueValues(nodes.flatMap((node) => [node.metadata.severity, node.state])),
    }
  }, [graph, recordByUid])
  const activeSelection = useMemo(() => {
    const nodeIds = new Set<string>()
    const edgeIds = new Set<string>()
    if (!selected || !projected) return { nodeIds, edgeIds }
    if ('type' in selected) {
      nodeIds.add(selected.id)
      for (const edge of projected.edges) {
        if (edge.source === selected.id || edge.target === selected.id) {
          nodeIds.add(edge.source)
          nodeIds.add(edge.target)
          edgeIds.add(edge.id)
        }
      }
    } else {
      nodeIds.add(selected.source)
      nodeIds.add(selected.target)
      edgeIds.add(selected.id)
    }
    return { nodeIds, edgeIds }
  }, [selected, projected])
  const timelineItems = useMemo(() => {
    if (!filtered || !projected) return []
    const displayNodeByMemberId = new Map<string, DisplayGraphNode>()
    for (const node of projected.nodes) {
      for (const member of node.eventMembers ?? []) displayNodeByMemberId.set(member.id, node)
      if (node.type === 'event') displayNodeByMemberId.set(node.id, node)
    }
    return filtered.nodes
      .filter((node) => node.type === 'event')
      .sort((a, b) => a.first_seen_utc.localeCompare(b.first_seen_utc))
      .map((event) => ({
        event,
        record: event.evidence_event_uids.map((uid) => recordByUid.get(uid)).find(Boolean),
        displayNode: displayNodeByMemberId.get(event.id),
      }))
  }, [filtered, projected, recordByUid])

  useEffect(() => {
    if (!selected || !projected) return
    const stillVisible = 'type' in selected
      ? projected.nodes.some((node) => node.id === selected.id)
      : projected.edges.some((edge) => edge.id === selected.id)
    if (!stillVisible) setSelected(null)
  }, [selected, projected])

  const fitToScreen = useCallback(() => {
    if (!laid || !svgRef.current) return
    const rect = svgRef.current.getBoundingClientRect()
    if (rect.width <= 0 || rect.height <= 0) return
    const scaleX = rect.width / laid.width
    const scaleY = rect.height / laid.height
    const z = Math.max(0.25, Math.min(1.25, Math.min(scaleX, scaleY) * 0.92))
    const offsetX = Math.max(12, (rect.width - laid.width * z) / 2)
    const offsetY = Math.max(12, (rect.height - laid.height * z) / 2)
    setZoom(z)
    setPan({ x: offsetX, y: offsetY })
  }, [laid])

  // Auto-fit once on initial load or when focus node changes, never resetting on background refresh!
  useEffect(() => {
    if (laid && laid.positions.size > 0 && !hasInitialFit) {
      fitToScreen()
      setHasInitialFit(true)
    }
  }, [laid, hasInitialFit, fitToScreen])

  useEffect(() => {
    setHasInitialFit(false)
  }, [focusNodeId])

  function onWheel(e: React.WheelEvent) {
    e.preventDefault()
    setZoom((z) => Math.min(2.5, Math.max(0.2, z * (e.deltaY < 0 ? 1.08 : 0.92))))
  }

  function onMouseDown(e: React.MouseEvent) {
    const target = e.target as Element | null
    if (target?.closest('[data-interactive="true"]')) return
    dragRef.current = { x: e.clientX, y: e.clientY, px: pan.x, py: pan.y }
  }

  function onMouseMove(e: React.MouseEvent) {
    const d = dragRef.current
    if (!d) return
    setPan({ x: d.px + (e.clientX - d.x), y: d.py + (e.clientY - d.y) })
  }

  function onMouseUp() {
    dragRef.current = null
  }

  const hasData = !!projected && projected.nodes.length > 0

  return (
    <>
      <PageHeader
        title="Attack Graph"
        subtitle="Verified entity relationships from stored telemetry, deterministic rules, and threat cases"
        actions={
          <div className="flex items-center gap-2">
            {focusNodeId && (
              <button
                type="button"
                onClick={() => setFocusNodeId('')}
                className="inline-flex items-center gap-1 rounded border border-[#51469a] bg-[#211d3d] px-2 py-1 text-[11px] text-[#c8c0ff]"
              >
                <RotateCcw size={11} /> Reset focus
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setEntityTypeFilter('')
                setSeverityFilter('')
                setHostFilter('')
                setUserFilter('')
                setIpFilter('')
                setEventTypeFilter('')
                setGroupEvents(true)
                setSelected(null)
                setFocusNodeId('')
                setZoom(1)
                setPan({ x: 24, y: 24 })
                setHasInitialFit(false)
              }}
              className="inline-flex items-center gap-1 rounded border border-[#2a3040] px-2 py-1 text-[11px] text-slate-400 hover:text-white"
              title="Reset graph filters, layout and selection"
            >
              <RotateCcw size={11} /> Reset layout
            </button>
            <button
              onClick={() => void graphQuery.refresh()}
              aria-label="Refresh attack graph"
              className="rounded border border-[#2a3040] p-1.5 text-slate-400 hover:text-white"
            >
              <RefreshCw size={13} />
            </button>
          </div>
        }
      />
      <PageBody>
        <Panel title="Graph filters &amp; entity search" dense className="mb-3">
          <SmartFilterBar
            module="attack-graph"
            placeholder='Search graph nodes, processes, users, IPs, domains, hashes, or incidents (e.g. powershell.exe, case-)…'
            values={smartFilters}
            onChange={(next) => {
              setSmartFilters(next)
              setHasInitialFit(false)
            }}
            onClearAll={() => {
              setSmartFilters({ rawQuery: '', windowMinutes: 60 })
              setEntityTypeFilter('')
              setSeverityFilter('')
              setHostFilter('')
              setUserFilter('')
              setIpFilter('')
              setEventTypeFilter('')
              setFocusNodeId('')
              setHasInitialFit(false)
            }}
            extraControls={
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Entity type filter"
                  value={entityTypeFilter}
                  onChange={(e) => setEntityTypeFilter(e.target.value as GraphNodeType | '')}
                  className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-[11px] text-slate-300"
                >
                  <option value="">All entity types</option>
                  {Object.entries(TYPE_LABEL).map(([type, label]) => (
                    <option key={type} value={type}>{label}</option>
                  ))}
                </select>
                <select
                  aria-label="Severity filter"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-[11px] text-slate-300"
                >
                  <option value="">All severities / states</option>
                  {facetOptions.severities.map((value) => (
                    <option key={value} value={value}>{value === 'confirmed' ? 'Confirmed malicious' : value}</option>
                  ))}
                </select>
                <FacetSelect label="Host filter" value={hostFilter} values={facetOptions.hosts} onChange={setHostFilter} />
                <FacetSelect label="User filter" value={userFilter} values={facetOptions.users} onChange={setUserFilter} />
                <FacetSelect label="IP filter" value={ipFilter} values={facetOptions.ips} onChange={setIpFilter} />
                <FacetSelect label="Event type filter" value={eventTypeFilter} values={facetOptions.eventTypes} onChange={setEventTypeFilter} />
                <button
                  type="button"
                  aria-pressed={groupEvents}
                  onClick={() => {
                    setGroupEvents((grouped) => !grouped)
                    setHasInitialFit(false)
                  }}
                  className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-[11px] text-slate-300 hover:border-[#51469a]"
                  title={groupEvents ? 'Expand event clusters into individual events' : 'Group related events by host and event type'}
                >
                  {groupEvents ? 'Events grouped' : 'Events expanded'}
                </button>
              </div>
            }
          />
        </Panel>

        <div className="grid grid-cols-1 gap-3 xl:grid-cols-4">
          <div className="xl:col-span-3">
            <Panel
              title={`Attack chain · ${projected?.nodes.length ?? 0} visual nodes · ${projected?.edges.length ?? 0} edge bundles`}
              dense
              actions={
                <div className="flex items-center gap-1">
                  <GraphButton onClick={() => setZoom((z) => Math.min(2.5, z * 1.15))} label="Zoom in">
                    <Plus size={13} />
                  </GraphButton>
                  <GraphButton onClick={() => setZoom((z) => Math.max(0.2, z * 0.87))} label="Zoom out">
                    <Minus size={13} />
                  </GraphButton>
                  <GraphButton onClick={fitToScreen} label="Fit to screen">
                    <Maximize size={13} />
                  </GraphButton>
                  <GraphButton
                    onClick={() => {
                      setZoom(1)
                      setPan({ x: 24, y: 24 })
                      setHasInitialFit(false)
                    }}
                    label="Reset zoom and layout"
                  >
                    <RotateCcw size={13} />
                  </GraphButton>
                  <span className="ml-1 tabular text-[11px] text-slate-500">{(zoom * 100).toFixed(0)}%</span>
                </div>
              }
            >
              {graphQuery.loading && !graph ? (
                <div className="flex items-center gap-2 p-6 text-[12px] text-slate-400">
                  <Loader2 size={14} className="animate-spin" /> Building attack graph from stored relationships…
                </div>
              ) : graphQuery.error ? (
                <ErrorState error={graphQuery.error} onRetry={() => void graphQuery.refresh()} />
              ) : !hasData ? (
                <div className="px-3 py-2">
                  <EmptyState
                    title="No matching graph entities found for these filters."
                    message="This graph renders only genuine observed entities (hosts, users, processes, files, hashes, IPs, domains) and deterministic findings/cases. Adjust filters or expand the time window."
                    icon={<GitBranch size={28} />}
                  />
                </div>
              ) : (
                <>
                  {graph?.truncated && (
                    <div className="border-b border-amber-500/30 bg-amber-500/5 px-3 py-1.5 text-[10.5px] text-amber-200">
                      Showing {filtered!.nodes.length} prioritized nodes of {graph.total_nodes_available ?? filtered!.nodes.length} available. Use search or &ldquo;Expand neighborhood&rdquo; on a node to inspect deeper paths.
                    </div>
                  )}
                  <div
                    className="relative h-[560px] select-none overflow-hidden rounded bg-[#0d1015]"
                    onWheel={onWheel}
                    onMouseDown={onMouseDown}
                    onMouseMove={onMouseMove}
                    onMouseUp={onMouseUp}
                    onMouseLeave={onMouseUp}
                  >
                    <svg ref={svgRef} className="h-full w-full cursor-grab active:cursor-grabbing">
                      <defs>
                        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                          <path d="M 0 0 L 10 5 L 0 10 z" fill="#6d768d" />
                        </marker>
                      </defs>
                      <g transform={`translate(${pan.x},${pan.y}) scale(${zoom})`}>
                        {laid!.positions.size > 0 &&
                            projected!.edges.map((e) => {
                              const s = laid!.positions.get(e.source)
                              const t = laid!.positions.get(e.target)
                            if (!s || !t) return null
                              const x1 = s.x + GRAPH_NODE_WIDTH
                              const y1 = s.y + GRAPH_NODE_HEIGHT / 2
                            const x2 = t.x
                              const y2 = t.y + GRAPH_NODE_HEIGHT / 2
                            const mx = (x1 + x2) / 2
                              const sel = activeSelection.edgeIds.has(e.id)
                              const edgeHovered = hoveredId === e.id
                              const dimmed = !!selected && !sel
                            const dash =
                              e.origin === 'ai_inferred'
                                ? '2 3'
                                : e.origin === 'deterministic_correlation' || e.origin === 'deterministic_rule_match'
                                  ? '5 3'
                                  : undefined
                            return (
                              <g
                                key={e.id}
                                data-interactive="true"
                                className="cursor-pointer"
                                onMouseEnter={() => setHoveredId(e.id)}
                                onMouseLeave={() => setHoveredId('')}
                                onClick={(ev) => {
                                  ev.stopPropagation()
                                  setSelected(e)
                                }}
                              >
                                {/* Invisible wide hit target for easy edge selection */}
                                <path
                                  d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                                  fill="none"
                                  stroke="transparent"
                                  strokeWidth={12}
                                />
                                <path
                                  d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                                  fill="none"
                                  stroke={EDGE_COLORS[e.state] ?? '#64748b'}
                                  strokeWidth={sel ? 3 : Math.min(3, 1.35 + Math.log2(e.memberEdges.length + 1) * 0.45)}
                                  strokeDasharray={dash}
                                  markerEnd="url(#arrow)"
                                  opacity={dimmed ? 0.14 : sel || edgeHovered ? 1 : 0.72}
                                />
                                {(sel || edgeHovered) && (
                                  <text
                                    x={mx}
                                    y={(y1 + y2) / 2 - 5}
                                    textAnchor="middle"
                                    fontSize={9}
                                    fill="#e2e8f0"
                                    stroke="#0d1015"
                                    strokeWidth={3}
                                    paintOrder="stroke"
                                  >
                                    {e.label}{e.memberEdges.length > 1 ? ` · ${e.memberEdges.length} relations` : ''}
                                  </text>
                                )}
                              </g>
                            )
                          })}

                        {projected!.nodes.map((n) => {
                          const p = laid!.positions.get(n.id)
                          if (!p) return null
                          const c = NODE_COLORS[n.state] ?? NODE_COLORS.unknown
                          const sel = selected?.id === n.id
                          const nodeActive = activeSelection.nodeIds.has(n.id)
                          const dimmed = !!selected && !nodeActive
                          const typeStyle = TYPE_STYLE[n.type] ?? { color: '#cbd5e1', icon: CircleHelp }
                          const NodeIcon = typeStyle.icon
                          const label = displayNodeLabel(n)
                          return (
                            <g
                              key={n.id}
                              data-interactive="true"
                              transform={`translate(${p.x},${p.y})`}
                              className="cursor-pointer"
                              opacity={dimmed ? 0.23 : 1}
                              onMouseEnter={() => setHoveredId(n.id)}
                              onMouseLeave={() => setHoveredId('')}
                              onClick={(ev) => {
                                ev.stopPropagation()
                                setSelected(n)
                              }}
                            >
                              <rect
                                width={GRAPH_NODE_WIDTH}
                                height={GRAPH_NODE_HEIGHT}
                                rx={8}
                                fill={c.fill}
                                stroke={sel ? '#ffffff' : nodeActive ? typeStyle.color : c.stroke}
                                strokeWidth={sel ? 2.4 : nodeActive ? 2 : 1.2}
                              />
                              <NodeIcon x={10} y={10} width={16} height={16} color={typeStyle.color} strokeWidth={2} />
                              <text x={33} y={22} fontSize={10.5} fill={c.text} fontWeight={600}>
                                {label.length > 27 ? label.slice(0, 26) + '…' : label}
                              </text>
                              <text x={33} y={42} fontSize={8.5} fill="#94a3b8">
                                {(TYPE_LABEL[n.type] ?? n.type)} · {n.state}
                                {n.eventMembers && n.eventMembers.length > 1 ? ` · ${n.eventMembers.length} events` : ''}
                              </text>
                            </g>
                          )
                        })}
                      </g>
                    </svg>

                  </div>
                  <div className="border-t border-[#232836] bg-[#10131a]">
                    <button
                      type="button"
                      onClick={() => setLegendOpen((open) => !open)}
                      aria-expanded={legendOpen}
                      className="flex w-full items-center gap-1.5 px-3 py-2 text-left text-[11px] font-semibold text-slate-300 hover:bg-[#151923]"
                    >
                      {legendOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                      Graph legend
                      <span className="font-normal text-slate-500">Entity types · activity state · relationship provenance</span>
                    </button>
                    {legendOpen && (
                      <div className="space-y-2 px-3 pb-3 text-[10px]">
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                          <span className="font-semibold uppercase tracking-wider text-slate-500">Activity</span>
                          {(Object.keys(NODE_COLORS) as ActivityState[]).map((state) => (
                            <span key={state} className="flex items-center gap-1 text-slate-400">
                              <span
                                className="inline-block h-2.5 w-2.5 rounded"
                                style={{ background: NODE_COLORS[state].fill, border: `1px solid ${NODE_COLORS[state].stroke}` }}
                              />
                              {state === 'confirmed' ? 'Confirmed malicious' : state}
                            </span>
                          ))}
                        </div>
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                          <span className="font-semibold uppercase tracking-wider text-slate-500">Entities</span>
                          {Object.entries(TYPE_STYLE).map(([type, style]) => {
                            const Icon = style.icon
                            return (
                              <span key={type} className="flex items-center gap-1 text-slate-400">
                                <Icon size={11} color={style.color} /> {TYPE_LABEL[type] ?? type}
                              </span>
                            )
                          })}
                        </div>
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-400">
                          <span className="font-semibold uppercase tracking-wider text-slate-500">Relationship origin</span>
                          <span>━━ Directly observed</span>
                          <span>- - Deterministic rule / correlation</span>
                          <span>··· AI-inferred</span>
                          <span className="text-slate-500">Scroll to zoom · drag to pan</span>
                        </div>
                      </div>
                    )}
                  </div>
                  <div className="border-t border-[#232836] bg-[#10131a]">
                    <button
                      type="button"
                      onClick={() => setTimelineOpen((open) => !open)}
                      aria-expanded={timelineOpen}
                      className="flex w-full items-center gap-1.5 px-3 py-2 text-left text-[11px] font-semibold text-slate-300 hover:bg-[#151923]"
                    >
                      {timelineOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                      Chronological event timeline
                      <span className="font-normal text-slate-500">({timelineItems.length} evidence events · earliest to latest)</span>
                    </button>
                    {timelineOpen && (
                      <div className="flex items-start gap-2 overflow-x-auto px-3 pb-3">
                        {timelineItems.length === 0 ? (
                          <span className="py-2 text-[10px] text-slate-500">No event records in the current graph scope.</span>
                        ) : timelineItems.map(({ event, record, displayNode }, index) => (
                          <div key={event.id} className="flex shrink-0 items-center">
                            <button
                              type="button"
                              disabled={!displayNode}
                              onClick={() => displayNode && setSelected(displayNode)}
                              className="w-[176px] rounded border border-[#2a3040] bg-[#0d1015] p-2 text-left hover:border-[#7366d4] disabled:opacity-50"
                              title={`${record ? `EID ${record.event_id} · ${record.host}` : event.label} · ${fmtUtc(record?.event_time_utc ?? event.first_seen_utc)}`}
                            >
                              <span className="block truncate text-[10px] font-semibold text-slate-200">
                                {record
                                  ? `EID ${record.event_id} · ${record.host}`
                                  : `${event.metadata.event_id ? `EID ${event.metadata.event_id}` : 'Event'} · ${event.metadata.host ?? event.label}`}
                              </span>
                              <span className="mt-1 block font-mono text-[9px] text-slate-500">{fmtTimeShort(record?.event_time_utc ?? event.first_seen_utc)}</span>
                              <span className="mt-1 block text-[9px] capitalize" style={{ color: NODE_COLORS[event.state].text }}>
                                {event.state} · {record?.channel ?? event.metadata.channel ?? 'event'}
                              </span>
                            </button>
                            {index < timelineItems.length - 1 && <span className="px-1 text-[#64748b]" aria-hidden="true">→</span>}
                          </div>
                        ))}
                        {timelineEvidenceLoading && (
                          <span className="flex shrink-0 items-center gap-1 py-2 text-[10px] text-slate-500">
                            <Loader2 size={11} className="animate-spin" /> Resolving stored event details…
                          </span>
                        )}
                        {timelineEvidenceError && (
                          <span role="alert" className="shrink-0 py-2 text-[10px] text-amber-300">
                            Stored event details unavailable: {timelineEvidenceError}
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                </>
              )}
            </Panel>
          </div>

          {/* Side panel: selected node/edge details + live supporting records */}
          <Panel title="Entity &amp; relationship evidence" dense>
            <div className="p-3">
              {!selected ? (
                <EmptyState
                  title="Select a node or edge"
                  message="Click any node or relationship edge to inspect real supporting events, timestamps, provenance origin, and linked findings or cases."
                  icon={<Box size={24} />}
                />
              ) : 'type' in selected ? (
                <NodeEvidence
                  node={selected}
                  evidence={evidenceData}
                  loading={evidenceLoading}
                  error={evidenceError}
                  onExpandNode={() => {
                    setFocusNodeId(selected.eventMembers?.[0]?.id ?? selected.id)
                    setHasInitialFit(false)
                  }}
                  onClose={() => setSelected(null)}
                />
              ) : (
                <EdgeEvidence
                  edge={selected}
                  sourceNode={nodeMap.get(selected.source)}
                  targetNode={nodeMap.get(selected.target)}
                  evidence={evidenceData}
                  loading={evidenceLoading}
                  error={evidenceError}
                  onClose={() => setSelected(null)}
                />
              )}
            </div>
          </Panel>
        </div>
      </PageBody>
    </>
  )
}

function GraphButton({
  onClick,
  label,
  children,
}: {
  onClick: () => void
  label: string
  children: React.ReactNode
}) {
  return (
    <button
      onClick={onClick}
      title={label}
      aria-label={label}
      className="rounded border border-[#2a3040] bg-[#171b24] p-1 text-slate-400 hover:border-[#3a415a] hover:text-slate-200"
    >
      {children}
    </button>
  )
}

function FacetSelect({
  label,
  value,
  values,
  onChange,
}: {
  label: string
  value: string
  values: string[]
  onChange: (value: string) => void
}) {
  const name = label.replace(' filter', '').toLowerCase()
  return (
    <select
      aria-label={label}
      value={value}
      onChange={(event) => onChange(event.target.value)}
      className="max-w-[180px] rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-[11px] text-slate-300"
    >
      <option value="">All {name === 'ip' ? 'IPs' : `${name}s`}</option>
      {values.map((option) => <option key={option} value={option}>{option}</option>)}
    </select>
  )
}

function SupportingRecordsBlock({
  uids,
  evidence,
  loading,
  error,
}: {
  uids: string[]
  evidence: AttackGraphEvidenceResponse | null
  loading: boolean
  error: string | null
}) {
  return (
    <div className="space-y-2.5 border-t border-[#232836] pt-2.5">
      <div className="text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">
        Supporting records · {evidence?.events.length ?? 0} retrieved / {uids.length} references
      </div>
      {loading ? (
        <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
          <Loader2 size={12} className="animate-spin" /> Loading event records…
        </div>
      ) : error ? (
        <div className="text-[11px] text-red-300">Failed to load evidence: {error}</div>
      ) : (
        <>
          {evidence?.fallback_notice && (
            <div role="status" className="rounded border border-amber-500/30 bg-amber-500/5 p-2 text-[10px] text-amber-200">
              {evidence.fallback_notice}
            </div>
          )}
          {evidence?.related_alerts && evidence.related_alerts.length > 0 && (
            <div className="space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-slate-500">Associated Findings / Alerts</div>
              {evidence.related_alerts.map((a) => (
                <Link
                  key={a.alert_uid}
                  to={`/findings#${encodeURIComponent(a.alert_uid)}`}
                  className="flex items-center justify-between gap-2 rounded border border-[#232836] bg-[#0f1218] px-2 py-1 text-[10.5px] hover:border-[#7c6cf6]"
                >
                  <span className="truncate text-slate-200">{a.title}</span>
                  <div className="flex shrink-0 items-center gap-1">
                    <SeverityBadge severity={a.severity} />
                    <StatusBadge status={a.status} />
                  </div>
                </Link>
              ))}
            </div>
          )}

          {evidence?.related_cases && evidence.related_cases.length > 0 && (
            <div className="space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-slate-500">Associated Threat Cases</div>
              {evidence.related_cases.map((c) => (
                <Link
                  key={c.case_id}
                  to="/cases"
                  className="flex items-center justify-between gap-2 rounded border border-[#232836] bg-[#0f1218] px-2 py-1 text-[10.5px] hover:border-[#7c6cf6]"
                >
                  <span className="truncate text-slate-200">{c.classification}</span>
                  <StatusBadge status={c.status} />
                </Link>
              ))}
            </div>
          )}

          <div className="max-h-64 space-y-1.5 overflow-y-auto">
            {(evidence?.events ?? []).map((ev) => (
              <div key={ev.event_uid} className="rounded border border-[#232836] bg-[#0d1015] p-2 text-[10.5px]">
                <div className="flex items-center justify-between gap-1">
                  <span className="font-mono text-[#aaa0fb]">
                    EID {ev.event_id} · {ev.host}
                  </span>
                  <Link
                    to={`/investigation?event_uid=${encodeURIComponent(ev.event_uid)}`}
                    className="inline-flex items-center gap-0.5 text-[10px] text-[#aaa0fb] hover:underline"
                  >
                    Inspect <ExternalLink size={9} />
                  </Link>
                </div>
                <div className="mt-0.5 text-slate-300">{ev.short_description}</div>
                <div className="mt-0.5 font-mono text-[9.5px] text-slate-500">
                  {fmtUtc(ev.event_time_utc)} · {ev.channel}
                </div>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  )
}

function NodeEvidence({
  node,
  evidence,
  loading,
  error,
  onExpandNode,
  onClose,
}: {
  node: DisplayGraphNode
  evidence: AttackGraphEvidenceResponse | null
  loading: boolean
  error: string | null
  onExpandNode: () => void
  onClose: () => void
}) {
  return (
    <div className="space-y-3 text-[11.5px]">
      <div className="flex items-center justify-between gap-2">
        <span
          className="rounded border px-2 py-0.5 text-[10px] font-semibold uppercase"
          style={{
            color: (NODE_COLORS[node.state] ?? NODE_COLORS.unknown).text,
            borderColor: (NODE_COLORS[node.state] ?? NODE_COLORS.unknown).stroke + '66',
            background: (NODE_COLORS[node.state] ?? NODE_COLORS.unknown).fill + '66',
          }}
        >
          {node.state === 'confirmed' ? 'confirmed malicious' : node.state}
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onExpandNode}
            className="inline-flex items-center gap-1 rounded border border-[#3d366d] bg-[#1c1836] px-2 py-0.5 text-[10px] text-[#d0c9ff] hover:bg-[#27214a]"
          >
            <Expand size={10} /> Expand neighborhood
          </button>
          <button onClick={onClose} aria-label="Close details" className="text-slate-500 hover:text-slate-300">
            <X size={13} />
          </button>
        </div>
      </div>

      <dl className="grid grid-cols-[96px_1fr] gap-x-2 gap-y-1">
        <dt className="text-slate-500">Entity</dt>
        <dd className="break-all font-medium text-slate-100">{displayNodeLabel(node)}</dd>
        <dt className="text-slate-500">Type</dt>
        <dd className="text-slate-200">{TYPE_LABEL[node.type] ?? node.type}</dd>
        <dt className="text-slate-500">First seen</dt>
        <dd className="tabular text-slate-300">{fmtTimeShort(node.first_seen_utc)}</dd>
        <dt className="text-slate-500">Last seen</dt>
        <dd className="tabular text-slate-300">{fmtTimeShort(node.last_seen_utc)}</dd>
        {Object.entries(node.metadata).filter(([key]) => key !== 'visual_group' && key !== 'event_count').map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-slate-500">{k.replaceAll('_', ' ')}</dt>
            <dd className="break-all font-mono text-[10.5px] text-slate-300">{v}</dd>
          </div>
        ))}
      </dl>

      {node.eventMembers && node.eventMembers.length > 0 && (
        <div className="space-y-1.5 border-t border-[#232836] pt-2.5">
          <div className="text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">
            Grouped event records ({node.eventMembers.length})
          </div>
          <div className="max-h-36 space-y-1 overflow-y-auto">
            {node.eventMembers.slice(0, 100).map((event) => (
              <div key={event.id} className="flex items-center justify-between gap-2 rounded border border-[#232836] bg-[#0f1218] px-2 py-1">
                <span className="truncate text-slate-300">
                  EID {event.metadata.event_id ?? '—'} · {event.metadata.channel ?? 'event'}
                  <span className="ml-1 font-mono text-[9px] text-slate-500">{fmtTimeShort(event.first_seen_utc)}</span>
                </span>
                {event.evidence_event_uids[0] && (
                  <Link
                    to={`/investigation?event_uid=${encodeURIComponent(event.evidence_event_uids[0])}`}
                    className="shrink-0 text-[10px] text-[#aaa0fb] hover:underline"
                  >
                    Evidence <ExternalLink size={9} className="inline" />
                  </Link>
                )}
              </div>
            ))}
          </div>
          {node.collapsedEdges && node.collapsedEdges.length > 0 && (
            <div className="text-[10px] text-slate-500">
              {node.collapsedEdges.length} self-relationship records retained in this event cluster.
            </div>
          )}
        </div>
      )}

      {node.type === 'alert' && node.metadata.alert_uid && (
        <div className="flex flex-wrap gap-2">
          <Link to={`/findings#${encodeURIComponent(node.metadata.alert_uid)}`} className="text-[11px] text-[#aaa0fb] hover:underline">
            Open Finding →
          </Link>
          <Link to="/alerts" className="text-[11px] text-[#aaa0fb] hover:underline">
            Open Alerts →
          </Link>
        </div>
      )}
      {node.type === 'incident' && (
        <Link to="/cases" className="inline-block text-[11px] text-[#aaa0fb] hover:underline">
          Open Threat Case →
        </Link>
      )}

      <SupportingRecordsBlock uids={node.evidence_event_uids} evidence={evidence} loading={loading} error={error} />
    </div>
  )
}

function EdgeEvidence({
  edge,
  sourceNode,
  targetNode,
  evidence,
  loading,
  error,
  onClose,
}: {
  edge: DisplayGraphEdge
  sourceNode?: GraphNode
  targetNode?: GraphNode
  evidence: AttackGraphEvidenceResponse | null
  loading: boolean
  error: string | null
  onClose: () => void
}) {
  return (
    <div className="space-y-3 text-[11.5px]">
      <div className="flex items-center justify-between">
        <span className="font-semibold text-slate-200">Relationship bundle</span>
        <button onClick={onClose} aria-label="Close relationship details" className="text-slate-500 hover:text-slate-300">
          <X size={13} />
        </button>
      </div>

      <div className="rounded border border-[#232836] bg-[#0f1218] p-2.5 text-[11.5px] text-slate-200">
        {edge.explanation || `${sourceNode ? displayNodeLabel(sourceNode) : edge.source} ${edge.label} ${targetNode ? displayNodeLabel(targetNode) : edge.target}`}
      </div>

      <dl className="grid grid-cols-[96px_1fr] gap-x-2 gap-y-1">
        <dt className="text-slate-500">From</dt>
        <dd className="break-all text-slate-200">
          {sourceNode ? `${displayNodeLabel(sourceNode)} (${TYPE_LABEL[sourceNode.type] ?? sourceNode.type})` : edge.source}
        </dd>
        <dt className="text-slate-500">To</dt>
        <dd className="break-all text-slate-200">
          {targetNode ? `${displayNodeLabel(targetNode)} (${TYPE_LABEL[targetNode.type] ?? targetNode.type})` : edge.target}
        </dd>
        <dt className="text-slate-500">Relation</dt>
        <dd className="text-slate-200">{edge.label}</dd>
        <dt className="text-slate-500">Origin</dt>
        <dd className="text-[#c1b8ff]">{ORIGIN_LABEL[edge.origin] ?? edge.origin}</dd>
        <dt className="text-slate-500">State</dt>
        <dd className="capitalize text-slate-200">{edge.state}</dd>
        <dt className="text-slate-500">Timestamp</dt>
        <dd className="tabular text-slate-300">{fmtTimeShort(edge.timestamp_utc)}</dd>
        <dt className="text-slate-500">Grouped records</dt>
        <dd className="text-slate-300">{edge.memberEdges.length} underlying relationships</dd>
      </dl>

      {edge.memberEdges.length > 1 && (
        <div className="max-h-32 space-y-1 overflow-y-auto border-t border-[#232836] pt-2">
          {edge.memberEdges.slice(0, 100).map((member) => (
            <div key={member.id} className="flex items-center justify-between gap-2 text-[10px]">
              <span className="truncate text-slate-400">{ORIGIN_LABEL[member.origin] ?? member.origin}</span>
              <span className="shrink-0 font-mono text-slate-500">{fmtTimeShort(member.timestamp_utc)}</span>
            </div>
          ))}
        </div>
      )}

      <SupportingRecordsBlock uids={edge.evidence_event_uids} evidence={evidence} loading={loading} error={error} />
    </div>
  )
}

