import dagre from '@dagrejs/dagre'
import type { AttackGraphData, AttackGraphEdge, AttackGraphNode } from './types'

export interface GraphEventRecord {
  event_uid: string
  event_time_utc: string
  host: string
  channel: string
  event_id: number
  user?: string | null
  network_summary?: string | null
}

export interface DisplayGraphNode extends AttackGraphNode {
  eventMembers?: AttackGraphNode[]
  collapsedEdges?: AttackGraphEdge[]
}

export interface DisplayGraphEdge extends AttackGraphEdge {
  memberEdges: AttackGraphEdge[]
}

export interface DisplayGraph {
  nodes: DisplayGraphNode[]
  edges: DisplayGraphEdge[]
}

const NODE_WIDTH = 196
const NODE_HEIGHT = 58

const TYPE_ORDER: Record<string, number> = {
  incident: 0,
  alert: 1,
  host: 2,
  user: 3,
  process: 4,
  network: 5,
  remote_host: 6,
  domain: 7,
  file: 8,
  hash: 9,
  registry: 10,
  event: 11,
}

const STATE_ORDER: Record<string, number> = {
  unknown: 0,
  observed: 1,
  suspicious: 2,
  confirmed: 3,
}

function unique(values: string[]): string[] {
  return [...new Set(values)]
}

function strongestState(states: string[]): string {
  return states.reduce(
    (strongest, state) => (STATE_ORDER[state] ?? 0) > (STATE_ORDER[strongest] ?? 0) ? state : strongest,
    'unknown',
  )
}

export function projectAttackGraph(
  data: AttackGraphData,
  groupEvents: boolean,
  eventRecords: ReadonlyMap<string, GraphEventRecord> = new Map(),
): DisplayGraph {
  const displayNodes: DisplayGraphNode[] = []
  const nodeById = new Map(data.nodes.map((node) => [node.id, node]))
  const displayIdBySourceId = new Map<string, string>()
  const eventHostById = new Map<string, AttackGraphNode>()

  for (const edge of data.edges) {
    const source = nodeById.get(edge.source)
    const target = nodeById.get(edge.target)
    if (source?.type === 'event' && target?.type === 'host') eventHostById.set(source.id, target)
    if (target?.type === 'event' && source?.type === 'host') eventHostById.set(target.id, source)
  }

  if (!groupEvents) {
    for (const node of data.nodes) {
      displayNodes.push({ ...node, collapsedEdges: [] })
      displayIdBySourceId.set(node.id, node.id)
    }
  } else {
    const eventGroups = new Map<string, AttackGraphNode[]>()
    for (const node of data.nodes) {
      if (node.type !== 'event') {
        displayNodes.push({ ...node, collapsedEdges: [] })
        displayIdBySourceId.set(node.id, node.id)
        continue
      }

      const hostNode = eventHostById.get(node.id)
      const eventRecord = node.evidence_event_uids.map((uid) => eventRecords.get(uid)).find(Boolean)
      const host = hostNode?.label ?? eventRecord?.host ?? (node.label.split(' · ').slice(1).join(' · ') || 'Unknown host')
      const eventId = node.metadata.event_id ?? (eventRecord ? String(eventRecord.event_id) : 'unknown')
      const channel = node.metadata.channel ?? eventRecord?.channel ?? 'unknown channel'
      const groupKey = `${host.toLocaleLowerCase()}|${eventId}|${channel.toLocaleLowerCase()}`
      const members = eventGroups.get(groupKey) ?? []
      members.push(node)
      eventGroups.set(groupKey, members)
    }

    for (const [groupKey, members] of eventGroups) {
      const first = members[0]
      const hostNode = eventHostById.get(first.id)
      const eventRecord = first.evidence_event_uids.map((uid) => eventRecords.get(uid)).find(Boolean)
      const host = hostNode?.label ?? eventRecord?.host ?? (first.label.split(' · ').slice(1).join(' · ') || 'Unknown host')
      const eventId = first.metadata.event_id ?? (eventRecord ? String(eventRecord.event_id) : 'unknown')
      const channel = first.metadata.channel ?? eventRecord?.channel ?? 'unknown channel'
      const id = `event-group:${encodeURIComponent(groupKey)}`
      const eventLabel = eventId === 'unknown' ? `Events · ${host}` : `EID ${eventId} · ${host}`
      const group: DisplayGraphNode = {
        ...first,
        id,
        label: `${eventLabel}${members.length > 1 ? ` · ${members.length} events` : ''}`,
        state: strongestState(members.map((member) => member.state)) as AttackGraphNode['state'],
        first_seen_utc: members.reduce((value, member) => member.first_seen_utc < value ? member.first_seen_utc : value, first.first_seen_utc),
        last_seen_utc: members.reduce((value, member) => member.last_seen_utc > value ? member.last_seen_utc : value, first.last_seen_utc),
        evidence_event_uids: unique(members.flatMap((member) => member.evidence_event_uids)),
        metadata: {
          ...first.metadata,
          visual_group: 'event-cluster',
          host,
          event_id: eventId,
          channel,
          event_count: String(members.length),
        },
        eventMembers: members,
        collapsedEdges: [],
      }
      displayNodes.push(group)
      for (const member of members) displayIdBySourceId.set(member.id, id)
    }
  }

  const displayNodeById = new Map(displayNodes.map((node) => [node.id, node]))
  const bundledEdges = new Map<string, DisplayGraphEdge>()
  for (const edge of data.edges) {
    const source = displayIdBySourceId.get(edge.source)
    const target = displayIdBySourceId.get(edge.target)
    if (!source || !target) continue

    if (source === target) {
      displayNodeById.get(source)?.collapsedEdges?.push(edge)
      continue
    }

    const key = `${source}\u001f${target}\u001f${edge.label}\u001f${edge.origin}`
    const bundle = bundledEdges.get(key)
    if (bundle) {
      bundle.memberEdges.push(edge)
      bundle.state = strongestState(bundle.memberEdges.map((member) => member.state)) as AttackGraphEdge['state']
      bundle.timestamp_utc = edge.timestamp_utc < bundle.timestamp_utc ? edge.timestamp_utc : bundle.timestamp_utc
      bundle.evidence_event_uids = unique([...bundle.evidence_event_uids, ...edge.evidence_event_uids])
    } else {
      bundledEdges.set(key, {
        ...edge,
        id: `visual-edge:${encodeURIComponent(key)}`,
        source,
        target,
        memberEdges: [edge],
      })
    }
  }

  return { nodes: displayNodes, edges: [...bundledEdges.values()] }
}

export function layoutAttackGraph(nodes: DisplayGraphNode[], edges: DisplayGraphEdge[]) {
  const positions = new Map<string, { x: number; y: number }>()
  if (!nodes.length) return { positions, width: 720, height: 420 }

  const graph = new dagre.graphlib.Graph()
  graph.setGraph({
    rankdir: 'LR',
    ranker: 'network-simplex',
    acyclicer: 'greedy',
    nodesep: 54,
    ranksep: 108,
    edgesep: 22,
    marginx: 40,
    marginy: 40,
  })
  graph.setDefaultEdgeLabel(() => ({}))

  const orderedNodes = [...nodes].sort((a, b) => {
    const typeOrder = (TYPE_ORDER[a.type] ?? 99) - (TYPE_ORDER[b.type] ?? 99)
    if (typeOrder) return typeOrder
    const hostOrder = (a.metadata.host ?? '').localeCompare(b.metadata.host ?? '')
    if (hostOrder) return hostOrder
    const timeOrder = a.first_seen_utc.localeCompare(b.first_seen_utc)
    return timeOrder || a.label.localeCompare(b.label)
  })
  for (const node of orderedNodes) graph.setNode(node.id, { width: NODE_WIDTH, height: NODE_HEIGHT })

  const nodeIds = new Set(nodes.map((node) => node.id))
  const layoutPairs = new Set<string>()
  for (const edge of edges) {
    if (edge.source === edge.target || !nodeIds.has(edge.source) || !nodeIds.has(edge.target)) continue
    const key = `${edge.source}\u001f${edge.target}`
    if (layoutPairs.has(key)) continue
    layoutPairs.add(key)
    graph.setEdge(edge.source, edge.target)
  }

  dagre.layout(graph)
  for (const node of orderedNodes) {
    const point = graph.node(node.id)
    if (!point || !Number.isFinite(point.x) || !Number.isFinite(point.y)) continue
    positions.set(node.id, { x: point.x - NODE_WIDTH / 2, y: point.y - NODE_HEIGHT / 2 })
  }

  return {
    positions,
    width: Math.max(720, (graph.graph().width ?? 720) + 80),
    height: Math.max(420, (graph.graph().height ?? 420) + 80),
  }
}

export const GRAPH_NODE_WIDTH = NODE_WIDTH
export const GRAPH_NODE_HEIGHT = NODE_HEIGHT
