import { useEffect, useMemo, useRef, useState } from 'react'
import { Box, GitBranch, Maximize, Minus, Plus, X } from 'lucide-react'
import dagre from '@dagrejs/dagre'
import { PageBody, PageHeader } from '../components/PageHeader'
import { EmptyState, Panel } from '../components/ui'
import { Drawer } from './LiveMonitoring'
import { fmtTimeShort } from '../lib/format'

// ATTACK GRAPH — evidence policy:
// Every node and edge in this visualization MUST originate from actual stored events
// (e.g. Sysmon EID 1 process creation => process→parent-process edge with timestamp) or from
// correlation logic that is itself recorded in the case evidence snapshot. The correlation /
// graph-building engine is a pending backend phase, so this page renders an honest empty state
// and NO synthetic attack chains. The full interactive renderer below is complete: zoom, pan,
// fit-to-screen, node selection with evidence drawer, timeline filtering and the four
// activity states (observed / suspicious / confirmed-malicious / unknown) are implemented and
// activate on real graph data.

export type ActivityState = 'observed' | 'suspicious' | 'confirmed' | 'unknown'

export type GraphNodeType =
  | 'user'
  | 'process'
  | 'file'
  | 'registry'
  | 'network'
  | 'remote_host'
  | 'event'

export interface GraphNode {
  id: string
  label: string
  type: GraphNodeType
  state: ActivityState
  first_seen_utc: string
  last_seen_utc: string
  evidence_event_uids: string[]
  metadata: Record<string, string>
}

export interface GraphEdge {
  id: string
  source: string
  target: string
  label: string
  timestamp_utc: string
  state: ActivityState
  evidence_event_uids: string[]
}

export interface AttackGraphData {
  nodes: GraphNode[]
  edges: GraphEdge[]
}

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

const TYPE_LABEL: Record<GraphNodeType, string> = {
  user: 'User account',
  process: 'Process',
  file: 'File',
  registry: 'Registry',
  network: 'Network connection',
  remote_host: 'Remote host',
  event: 'Security event',
}

const NODE_W = 132
const NODE_H = 46

function layout(data: AttackGraphData) {
  const g = new dagre.graphlib.Graph()
  g.setGraph({ rankdir: 'LR', nodesep: 26, ranksep: 70, marginx: 24, marginy: 24 })
  g.setDefaultEdgeLabel(() => ({}))
  for (const n of data.nodes) g.setNode(n.id, { width: NODE_W, height: NODE_H })
  for (const e of data.edges) g.setEdge(e.source, e.target)
  dagre.layout(g)
  const pos = new Map<string, { x: number; y: number }>()
  for (const n of data.nodes) {
    const p = g.node(n.id)
    if (p) pos.set(n.id, { x: p.x - NODE_W / 2, y: p.y - NODE_H / 2 })
  }
  let width = (g.graph().width ?? 600) + 48
  let height = (g.graph().height ?? 400) + 48
  return { pos, width, height }
}

export default function AttackGraph() {
  const [graph] = useState<AttackGraphData | null>(null) // only real graph data, from the graph/correlation API
  const [selected, setSelected] = useState<GraphNode | GraphEdge | null>(null)
  const [zoom, setZoom] = useState(1)
  const [pan, setPan] = useState({ x: 0, y: 0 })
  const [stateFilter, setStateFilter] = useState<ActivityState | ''>('')
  const [timeFrom, setTimeFrom] = useState('')
  const [timeTo, setTimeTo] = useState('')
  const svgRef = useRef<SVGSVGElement>(null)
  const dragRef = useRef<{ x: number; y: number; px: number; py: number } | null>(null)

  const filtered = useMemo(() => {
    if (!graph) return null
    const nodes = graph.nodes.filter((n) => !stateFilter || n.state === stateFilter)
    const nodeIds = new Set(nodes.map((n) => n.id))
    const edges = graph.edges.filter(
      (e) =>
        (!stateFilter || e.state === stateFilter) &&
        nodeIds.has(e.source) &&
        nodeIds.has(e.target) &&
        (!timeFrom || e.timestamp_utc >= timeFrom) &&
        (!timeTo || e.timestamp_utc <= timeTo),
    )
    return { nodes, edges }
  }, [graph, stateFilter, timeFrom, timeTo])

  const laid = useMemo(() => (filtered ? layout(filtered) : null), [filtered])

  // fit-to-screen on data change
  useEffect(() => {
    if (laid && svgRef.current) {
      const rect = svgRef.current.getBoundingClientRect()
      const z = Math.min(1.4, Math.min(rect.width / laid.width, rect.height / laid.height))
      setZoom(Math.max(0.35, z))
      setPan({ x: 0, y: 0 })
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph])

  function fitToScreen() {
    if (!laid || !svgRef.current) return
    const rect = svgRef.current.getBoundingClientRect()
    const z = Math.min(1.4, Math.min(rect.width / laid.width, rect.height / laid.height))
    setZoom(Math.max(0.35, z))
    setPan({ x: 0, y: 0 })
  }

  function onWheel(e: React.WheelEvent) {
    e.preventDefault()
    setZoom((z) => Math.min(2.5, Math.max(0.3, z * (e.deltaY < 0 ? 1.08 : 0.93))))
  }

  function onMouseDown(e: React.MouseEvent) {
    if ((e.target as Element).tagName !== 'svg') return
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

  const hasData = !!filtered && filtered.nodes.length > 0

  return (
    <>
      <PageHeader
        title="Attack Graph"
        subtitle="Evidence-derived attack chain visualization — every edge traces to stored events"
        actions={
          <div className="flex items-center gap-2">
            <select
              value={stateFilter}
              onChange={(e) => setStateFilter(e.target.value as ActivityState | '')}
              className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1.5 text-[12px] text-slate-300 focus:outline-none"
            >
              <option value="">All activity states</option>
              <option value="observed">Observed</option>
              <option value="suspicious">Suspicious</option>
              <option value="confirmed">Confirmed malicious</option>
              <option value="unknown">Unknown</option>
            </select>
            <input
              type="datetime-local"
              value={timeFrom}
              onChange={(e) => setTimeFrom(e.target.value)}
              title="Timeline filter from (UTC)"
              className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1.5 text-[12px] text-slate-300 focus:outline-none"
            />
            <input
              type="datetime-local"
              value={timeTo}
              onChange={(e) => setTimeTo(e.target.value)}
              title="Timeline filter to (UTC)"
              className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1.5 text-[12px] text-slate-300 focus:outline-none"
            />
          </div>
        }
      />
      <PageBody>
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-4">
          <div className="xl:col-span-3">
            <Panel
              title="Attack chain"
              dense
              actions={
                <div className="flex items-center gap-1">
                  <GraphButton onClick={() => setZoom((z) => Math.min(2.5, z * 1.15))} label="Zoom in"><Plus size={13} /></GraphButton>
                  <GraphButton onClick={() => setZoom((z) => Math.max(0.3, z * 0.87))} label="Zoom out"><Minus size={13} /></GraphButton>
                  <GraphButton onClick={fitToScreen} label="Fit to screen"><Maximize size={13} /></GraphButton>
                  <span className="ml-1 tabular text-[11px] text-slate-500">{(zoom * 100).toFixed(0)}%</span>
                </div>
              }
            >
              {!hasData ? (
                <div className="px-3 py-2">
                  <EmptyState
                    title="No attack graph data — correlation engine pending"
                    message="Graph nodes and edges are built exclusively from stored events (process trees from Sysmon EID 1, file creation EID 11, registry EID 13, network EID 3, logons EID 4624/4648) and explicitly identified correlation logic. The graph builder is a pending backend phase, so no chain is rendered. Nothing here is invented — an empty graph is the truthful state."
                    icon={<GitBranch size={28} />}
                  />
                </div>
              ) : (
                <div
                  className="relative h-[520px] overflow-hidden rounded bg-[#0d1015]"
                  onWheel={onWheel}
                  onMouseDown={onMouseDown}
                  onMouseMove={onMouseMove}
                  onMouseUp={onMouseUp}
                  onMouseLeave={onMouseUp}
                >
                  <svg ref={svgRef} className="h-full w-full cursor-grab active:cursor-grabbing">
                    <g transform={`translate(${pan.x},${pan.y}) scale(${zoom})`}>
                      {laid!.pos.size > 0 &&
                        filtered!.edges.map((e) => {
                          const s = laid!.pos.get(e.source)
                          const t = laid!.pos.get(e.target)
                          if (!s || !t) return null
                          const x1 = s.x + NODE_W
                          const y1 = s.y + NODE_H / 2
                          const x2 = t.x
                          const y2 = t.y + NODE_H / 2
                          const mx = (x1 + x2) / 2
                          const sel = selected?.id === e.id
                          return (
                            <g key={e.id} className="cursor-pointer" onClick={() => setSelected(e)}>
                              <path
                                d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                                fill="none"
                                stroke={EDGE_COLORS[e.state]}
                                strokeWidth={sel ? 2.4 : 1.4}
                                markerEnd="url(#arrow)"
                                opacity={sel ? 1 : 0.75}
                              />
                              <text
                                x={mx}
                                y={(y1 + y2) / 2 - 5}
                                textAnchor="middle"
                                fontSize={8.5}
                                fill="#8a93a6"
                              >
                                {e.label} · {fmtTimeShort(e.timestamp_utc)}
                              </text>
                            </g>
                          )
                        })}
                      <defs>
                        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                          <path d="M 0 0 L 10 5 L 0 10 z" fill="#5b647a" />
                        </marker>
                      </defs>
                      {filtered!.nodes.map((n) => {
                        const p = laid!.pos.get(n.id)
                        if (!p) return null
                        const c = NODE_COLORS[n.state]
                        const sel = selected?.id === n.id
                        return (
                          <g
                            key={n.id}
                            transform={`translate(${p.x},${p.y})`}
                            className="cursor-pointer"
                            onClick={() => setSelected(n)}
                          >
                            <rect
                              width={NODE_W}
                              height={NODE_H}
                              rx={5}
                              fill={c.fill}
                              stroke={c.stroke}
                              strokeWidth={sel ? 2.2 : 1.2}
                            />
                            <text x={10} y={18} fontSize={10} fill={c.text} fontWeight={600}>
                              {n.label.length > 18 ? n.label.slice(0, 17) + '…' : n.label}
                            </text>
                            <text x={10} y={33} fontSize={8.5} fill="#7c8496">
                              {TYPE_LABEL[n.type]} · {n.state}
                            </text>
                          </g>
                        )
                      })}
                    </g>
                  </svg>

                  {/* Legend */}
                  <div className="absolute bottom-2.5 left-2.5 flex flex-col gap-1 rounded-md border border-[#232836] bg-[#12151c]/95 p-2 text-[10.5px]">
                    {(Object.keys(NODE_COLORS) as ActivityState[]).map((s) => (
                      <div key={s} className="flex items-center gap-1.5 text-slate-400">
                        <span className="inline-block h-2.5 w-2.5 rounded" style={{ background: NODE_COLORS[s].fill, border: `1px solid ${NODE_COLORS[s].stroke}` }} />
                        {s === 'confirmed' ? 'Confirmed malicious' : s.charAt(0).toUpperCase() + s.slice(1)}
                      </div>
                    ))}
                    <div className="mt-1 border-t border-[#232836] pt-1 text-slate-500">
                      scroll = zoom · drag = pan
                    </div>
                  </div>
                </div>
              )}
            </Panel>
          </div>

          {/* Side: selected node/edge evidence */}
          <Panel title="Selection evidence">
            {!selected ? (
              <EmptyState
                title="No node selected"
                message="Click a node or edge in the graph to inspect its metadata, timestamps, activity state and the exact stored event UIDs that justify it."
                icon={<Box size={24} />}
              />
            ) : 'type' in selected ? (
              <NodeEvidence node={selected} onClose={() => setSelected(null)} />
            ) : (
              <EdgeEvidence edge={selected} onClose={() => setSelected(null)} />
            )}
          </Panel>
        </div>
      </PageBody>

      {selected && 'type' in selected && (
        <Drawer title={`Node evidence · ${selected.label}`} onClose={() => setSelected(null)}>
          <NodeEvidence node={selected} onClose={() => setSelected(null)} />
        </Drawer>
      )}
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
      className="rounded border border-[#2a3040] bg-[#171b24] p-1 text-slate-400 hover:border-[#3a415a] hover:text-slate-200"
    >
      {children}
    </button>
  )
}

function NodeEvidence({ node, onClose }: { node: GraphNode; onClose: () => void }) {
  return (
    <div className="space-y-3 text-[12px]">
      <div className="flex items-center justify-between">
        <span
          className="rounded border px-2 py-0.5 text-[10.5px] font-semibold uppercase"
          style={{
            color: NODE_COLORS[node.state].text,
            borderColor: NODE_COLORS[node.state].stroke + '55',
            background: NODE_COLORS[node.state].fill + '55',
          }}
        >
          {node.state === 'confirmed' ? 'confirmed malicious' : node.state}
        </span>
        <button onClick={onClose} className="text-slate-500 hover:text-slate-300">
          <X size={13} />
        </button>
      </div>
      <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1.5">
        <dt className="text-slate-500">Label</dt>
        <dd className="break-all text-slate-200">{node.label}</dd>
        <dt className="text-slate-500">Entity type</dt>
        <dd className="text-slate-200">{TYPE_LABEL[node.type]}</dd>
        <dt className="text-slate-500">First seen</dt>
        <dd className="tabular text-slate-300">{fmtTimeShort(node.first_seen_utc)}</dd>
        <dt className="text-slate-500">Last seen</dt>
        <dd className="tabular text-slate-300">{fmtTimeShort(node.last_seen_utc)}</dd>
        {Object.entries(node.metadata).map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-slate-500">{k}</dt>
            <dd className="break-all text-slate-300">{v}</dd>
          </div>
        ))}
      </dl>
      <div>
        <h5 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
          Supporting events ({node.evidence_event_uids.length})
        </h5>
        <ul className="space-y-1">
          {node.evidence_event_uids.map((uid) => (
            <li key={uid} className="break-all rounded border border-[#232836] bg-[#0f1218] px-2 py-1 font-mono text-[10.5px] text-slate-400">
              {uid}
            </li>
          ))}
        </ul>
        <p className="mt-2 text-[10.5px] leading-relaxed text-slate-500">
          Every node must cite stored event UIDs. The evidence drawer opens the full normalized
          event and its original raw payload once the event query API is exposed.
        </p>
      </div>
    </div>
  )
}

function EdgeEvidence({ edge, onClose }: { edge: GraphEdge; onClose: () => void }) {
  return (
    <div className="space-y-3 text-[12px]">
      <div className="flex items-center justify-between">
        <span className="text-slate-300">Relationship</span>
        <button onClick={onClose} className="text-slate-500 hover:text-slate-300">
          <X size={13} />
        </button>
      </div>
      <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1.5">
        <dt className="text-slate-500">Source</dt>
        <dd className="text-slate-200">{edge.source}</dd>
        <dt className="text-slate-500">Target</dt>
        <dd className="text-slate-200">{edge.target}</dd>
        <dt className="text-slate-500">Relation</dt>
        <dd className="text-slate-200">{edge.label}</dd>
        <dt className="text-slate-500">Timestamp</dt>
        <dd className="tabular text-slate-300">{fmtTimeShort(edge.timestamp_utc)}</dd>
        <dt className="text-slate-500">State</dt>
        <dd className="text-slate-200">{edge.state}</dd>
      </dl>
      <div>
        <h5 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
          Supporting events ({edge.evidence_event_uids.length})
        </h5>
        <ul className="space-y-1">
          {edge.evidence_event_uids.map((uid) => (
            <li key={uid} className="break-all rounded border border-[#232836] bg-[#0f1218] px-2 py-1 font-mono text-[10.5px] text-slate-400">
              {uid}
            </li>
          ))}
        </ul>
      </div>
    </div>
  )
}

export { NODE_COLORS, EDGE_COLORS }
