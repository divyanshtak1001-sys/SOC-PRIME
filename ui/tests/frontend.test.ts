import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'

import { ApiError, api } from '../src/lib/api.ts'
import {
  GRAPH_NODE_HEIGHT,
  GRAPH_NODE_WIDTH,
  layoutAttackGraph,
  projectAttackGraph,
} from '../src/lib/attackGraph'
import { fmtBytes, fmtUtc, truncate } from '../src/lib/format'
import type { AttackGraphData } from '../src/lib/types'

const UI_SRC = path.resolve(process.cwd(), 'src')

test('format helpers handle valid, empty, and long inputs safely', () => {
  assert.equal(fmtUtc(null), '—')
  assert.equal(fmtUtc('2026-12-09T10:00:00.000Z'), '2026-12-09 10:00:00.000 UTC')
  assert.equal(fmtBytes(512), '512 B')
  assert.equal(fmtBytes(2048), '2.0 KB')
  assert.equal(truncate('abcdef', 4), 'abcd…')
})

test('api client builds stream URL and query parameters without browser secrets', async () => {
  assert.equal(api.streamUrl(), '/api/v1/stream')
  let contextUrl = ''
  const contextFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request) => {
    contextUrl = String(input)
    return new Response(JSON.stringify({ page: 'Alerts' }), { status: 200 })
  }) as typeof fetch
  try {
    await api.assistantContext('alerts')
    assert.equal(contextUrl, '/api/v1/assistant/context?page=alerts')
  } finally {
    globalThis.fetch = contextFetch
  }
  const streamUrl = new URL(
    api.streamUrl('2026-12-16T17:00:00.000Z'),
    'http://localhost',
  )
  assert.equal(streamUrl.pathname, '/api/v1/stream')
  assert.equal(streamUrl.searchParams.get('since'), '2026-12-16T17:00:00.000Z')

  let seenUrl = ''
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request) => {
    seenUrl = String(input)
    return new Response(JSON.stringify({ events: [], next_cursor: null, total_matching: 0 }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  }) as typeof fetch

  try {
    const res = await api.listEvents({ host: 'windows10', channel: 'Security', event_id: 4625, limit: 25 })
    assert.equal(res.total_matching, 0)
    assert.equal(seenUrl, '/api/v1/events?host=windows10&channel=Security&event_id=4625&limit=25')

    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ detail: 'Rate limit exceeded' }), {
        status: 429,
        statusText: 'Too Many Requests',
      })) as typeof fetch

    await assert.rejects(
      () => api.health(),
      (err: unknown) => err instanceof ApiError && err.status === 429 && err.message === 'Rate limit exceeded',
    )
  } finally {
    globalThis.fetch = origFetch
  }
})

test('assistant exposes opt-out proactive navigation context without losing its persistent widget', () => {
  const widget = fs.readFileSync(path.join(UI_SRC, 'components/AssistantWidget.tsx'), 'utf8')
  assert.ok(widget.includes('useLocation()'))
  assert.ok(widget.includes('api.assistantContext(pageKey)'))
  assert.ok(widget.includes('socprime.assistant.proactive.v1'))
  assert.ok(widget.includes('Proactive messages'))
  assert.ok(widget.includes('Dismiss page context'))
})

test('UI source contains zero dangerouslySetInnerHTML and zero hardcoded collector tokens', () => {
  const walk = (dir: string): string[] =>
    fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
      const full = path.join(dir, entry.name)
      return entry.isDirectory() ? walk(full) : [full]
    })

  const files = walk(UI_SRC).filter((f) => f.endsWith('.ts') || f.endsWith('.tsx'))
  assert.ok(files.length >= 15)
  for (const f of files) {
    const text = fs.readFileSync(f, 'utf8')
    assert.equal(text.includes('dangerouslySetInnerHTML'), false, `Unsafe HTML injection in ${f}`)
    assert.equal(text.includes('SOC_PRIME_COLLECTOR_TOKEN'), false, `Secret reference in ${f}`)
  }
})

test('all eleven approved modules remain in order and share the assistant widget', () => {
  const layout = fs.readFileSync(path.join(UI_SRC, 'components/Layout.tsx'), 'utf8')
  const app = fs.readFileSync(path.join(UI_SRC, 'App.tsx'), 'utf8')
  const labels = [
    'Overview', 'Live Monitoring', 'Upload & Analyze', 'Findings', 'Alerts',
    'Threat Cases', 'Investigation', 'Attack Graph', 'Detection Analytics', 'Reports', 'Settings',
  ]
  const widget = fs.readFileSync(path.join(UI_SRC, 'components/AssistantWidget.tsx'), 'utf8')
  assert.ok(widget.includes('contextVisible'))
  assert.ok(widget.includes('setContextVisible(false)'))
  const positions = labels.map((label) => layout.indexOf(`label: '${label}'`))
  assert.ok(positions.every((position) => position >= 0))
  assert.deepEqual(positions, [...positions].sort((a, b) => a - b))
  assert.ok(layout.includes('<AssistantWidget />'))
  for (const route of [
    "path=\"monitoring\"", "path=\"upload\"", "path=\"findings\"", "path=\"alerts\"",
    "path=\"cases\"", "path=\"investigation\"", "path=\"attack-graph\"",
    "path=\"analytics\"", "path=\"reports\"", "path=\"settings\"",
  ]) assert.ok(app.includes(route), `Missing route ${route}`)
})


test('page modules use server-backed data and accurately disclose local-only upload', () => {
  const overview = fs.readFileSync(path.join(UI_SRC, 'pages/Overview.tsx'), 'utf8')
  assert.ok(overview.includes('api.cases(1440)'))
  assert.ok(overview.includes('filteredCases'))
  assert.ok(overview.includes('Most targeted hosts'))
  const live = fs.readFileSync(path.join(UI_SRC, 'pages/LiveMonitoring.tsx'), 'utf8')
  assert.ok(live.includes('search: smartFilters.search || undefined'))
  assert.ok(live.includes('severityFilteredFindings'))
  assert.ok(live.includes('listEventsCompact'))
  const upload = fs.readFileSync(path.join(UI_SRC, 'pages/UploadAnalyze.tsx'), 'utf8')
  assert.ok(upload.includes('has not been uploaded or analyzed'))
  assert.ok(!upload.includes('simulate local validation progress'))
  assert.ok(upload.includes('no data has been uploaded'))
  const settings = fs.readFileSync(path.join(UI_SRC, 'pages/Settings.tsx'), 'utf8')
  assert.ok(settings.includes('GET/PATCH /api/v1/alerts'))
  assert.ok(settings.includes('GET/PATCH /api/v1/cases'))
})

test('API data hook only applies the latest request and guards unmounts', () => {
  const hooks = fs.readFileSync(path.join(UI_SRC, 'lib/hooks.ts'), 'utf8')
  assert.ok(hooks.includes('requestId.current'))
  assert.ok(hooks.includes('currentRequest !== requestId.current'))
  assert.ok(hooks.includes('mounted.current'))
})

test('attack graph uses a bounded default window and does not refetch per telemetry event', () => {
  const graph = fs.readFileSync(path.join(UI_SRC, 'pages/AttackGraph.tsx'), 'utf8')
  assert.ok(graph.includes('windowMinutes: 60'))
  assert.ok(graph.includes('smartFilters.windowMinutes ?? 60'))
  assert.ok(graph.includes('60000'))
  assert.ok(!graph.includes("stream.addEventListener('event'"))
})

test('attack graph event projection bundles edges without dropping evidence references', () => {
  const graph: AttackGraphData = {
    nodes: [
      { id: 'evt-1', label: 'uid-1', type: 'event', state: 'observed', first_seen_utc: '2026-12-17T17:00:00Z', last_seen_utc: '2026-12-17T17:00:00Z', evidence_event_uids: ['uid-1'], metadata: { relationship_origin: 'directly_observed' } },
      { id: 'evt-2', label: 'uid-2', type: 'event', state: 'suspicious', first_seen_utc: '2026-12-17T17:01:00Z', last_seen_utc: '2026-12-17T17:01:00Z', evidence_event_uids: ['uid-2'], metadata: { relationship_origin: 'directly_observed' } },
      { id: 'host-a', label: 'host-a', type: 'host', state: 'observed', first_seen_utc: '2026-12-17T17:00:00Z', last_seen_utc: '2026-12-17T17:01:00Z', evidence_event_uids: ['uid-1', 'uid-2'], metadata: { host: 'host-a' } },
      { id: 'user-a', label: 'analyst', type: 'user', state: 'observed', first_seen_utc: '2026-12-17T17:00:00Z', last_seen_utc: '2026-12-17T17:01:00Z', evidence_event_uids: ['uid-1', 'uid-2'], metadata: { host: 'host-a' } },
      { id: 'proc-a', label: 'powershell.exe', type: 'process', state: 'observed', first_seen_utc: '2026-12-17T17:00:00Z', last_seen_utc: '2026-12-17T17:01:00Z', evidence_event_uids: ['uid-1', 'uid-2'], metadata: { host: 'host-a' } },
    ],
    edges: [
      { id: 'e1-host', source: 'evt-1', target: 'host-a', label: 'observed on host', timestamp_utc: '2026-12-17T17:00:00Z', state: 'observed', origin: 'directly_observed', evidence_event_uids: ['uid-1'] },
      { id: 'e2-host', source: 'evt-2', target: 'host-a', label: 'observed on host', timestamp_utc: '2026-12-17T17:01:00Z', state: 'observed', origin: 'directly_observed', evidence_event_uids: ['uid-2'] },
      { id: 'e1-user', source: 'evt-1', target: 'user-a', label: 'observed user', timestamp_utc: '2026-12-17T17:00:00Z', state: 'observed', origin: 'directly_observed', evidence_event_uids: ['uid-1'] },
      { id: 'e2-user', source: 'evt-2', target: 'user-a', label: 'observed user', timestamp_utc: '2026-12-17T17:01:00Z', state: 'suspicious', origin: 'directly_observed', evidence_event_uids: ['uid-2'] },
      { id: 'user-process', source: 'user-a', target: 'proc-a', label: 'executed process', timestamp_utc: '2026-12-17T17:00:00Z', state: 'observed', origin: 'directly_observed', evidence_event_uids: ['uid-1', 'uid-2'] },
    ],
    events_used: 2,
    truncated: false,
    relationship_policy: 'observed_and_deterministic_only',
    evaluation: {
      window_start_utc: '2026-12-17T17:00:00Z',
      window_end_utc: '2026-12-17T17:01:00Z',
      total_eligible_events: 2,
      evaluated_events: 2,
      skipped_events: 0,
      truncated: false,
      rules_loaded: 0,
      rules_executed: 0,
      rule_ids_executed: [],
      applicable_rule_ids: [],
      applicable_rules_count: 0,
      matches: 0,
      execution_status: 'complete',
      observed_channels: ['Security'],
      configured_channels: ['Security'],
      channels_without_events: [],
      unavailable_channels: [],
      collector_statuses: [],
      evaluation_latency_ms: 0,
    },
  }

  const records = new Map([
    ['uid-1', { event_uid: 'uid-1', event_time_utc: '2026-12-17T17:00:00Z', host: 'host-a', channel: 'Security', event_id: 4625 }],
    ['uid-2', { event_uid: 'uid-2', event_time_utc: '2026-12-17T17:01:00Z', host: 'host-a', channel: 'Security', event_id: 4625 }],
  ])
  const projected = projectAttackGraph(graph, true, records)
  const group = projected.nodes.find((node) => node.metadata.visual_group === 'event-cluster')
  assert.ok(group)
  assert.match(group.label, /EID 4625/)
  assert.deepEqual(group.evidence_event_uids, ['uid-1', 'uid-2'])
  assert.equal(group.eventMembers?.length, 2)
  const hostBundle = projected.edges.find((edge) => edge.label === 'observed on host')
  const userBundle = projected.edges.find((edge) => edge.label === 'observed user')
  assert.equal(hostBundle?.memberEdges.length, 2)
  assert.equal(userBundle?.memberEdges.length, 2)
  assert.equal(hostBundle?.source, group.id)
  assert.equal(userBundle?.source, group.id)

  const originalEvidence = new Set(graph.edges.flatMap((edge) => edge.evidence_event_uids))
  const projectedEvidence = new Set([
    ...projected.edges.flatMap((edge) => edge.evidence_event_uids),
    ...projected.nodes.flatMap((node) => node.collapsedEdges?.flatMap((edge) => edge.evidence_event_uids) ?? []),
  ])
  assert.deepEqual([...projectedEvidence].sort(), [...originalEvidence].sort())
})

test('attack graph hierarchical layout avoids node collisions', () => {
  const nodes = Array.from({ length: 12 }, (_, index) => ({
    id: `node-${index}`,
    label: `node-${index}`,
    type: index % 2 ? 'process' : 'host',
    state: 'observed' as const,
    first_seen_utc: `2026-12-17T17:${String(index).padStart(2, '0')}:00Z`,
    last_seen_utc: `2026-12-17T17:${String(index).padStart(2, '0')}:00Z`,
    evidence_event_uids: [`uid-${index}`],
    metadata: {},
  }))
  const edges = nodes.slice(0, -1).map((node, index) => ({
    id: `edge-${index}`,
    source: node.id,
    target: nodes[index + 1].id,
    label: 'observed relation',
    timestamp_utc: node.first_seen_utc,
    state: 'observed' as const,
    origin: 'directly_observed' as const,
    evidence_event_uids: node.evidence_event_uids,
    memberEdges: [],
  }))
  const { positions } = layoutAttackGraph(nodes, edges)
  const boxes = nodes.map((node) => {
    const position = positions.get(node.id)
    assert.ok(position)
    return { ...position, id: node.id }
  })

  for (let i = 0; i < boxes.length; i++) {
    for (let j = i + 1; j < boxes.length; j++) {
      const a = boxes[i]
      const b = boxes[j]
      const overlaps =
        a.x < b.x + GRAPH_NODE_WIDTH &&
        a.x + GRAPH_NODE_WIDTH > b.x &&
        a.y < b.y + GRAPH_NODE_HEIGHT &&
        a.y + GRAPH_NODE_HEIGHT > b.y
      assert.equal(overlaps, false, `${a.id} overlaps ${b.id}`)
    }
  }
})

test('assistant stays minimized by default and expands only after explicit user action', () => {
  const widget = fs.readFileSync(path.join(UI_SRC, 'components/AssistantWidget.tsx'), 'utf8')
  assert.ok(widget.includes("const [open, setOpen] = useState(false)"))
  assert.ok(widget.includes('function expand()'))
  assert.ok(widget.includes('onClick={open ? closePanel : expand}'))
  assert.ok(widget.includes('setOpen(true)'))
  assert.ok(widget.includes('unread > 99'))
  assert.ok(widget.includes('source.close()'))
  const navigationEffect = widget.slice(widget.indexOf('// Navigation:'), widget.indexOf('useEffect(() => {\n    try {\n      localStorage.setItem(PROACTIVE_KEY'))
  assert.ok(!navigationEffect.includes('setOpen(true)'))
})

test('assistant escapes clipped app containers and keeps its chat panel viewport-bounded', () => {
  const widget = fs.readFileSync(path.join(UI_SRC, 'components/AssistantWidget.tsx'), 'utf8')
  const styles = fs.readFileSync(path.join(UI_SRC, 'index.css'), 'utf8')
  assert.ok(widget.includes("import { createPortal } from 'react-dom'"))
  assert.ok(widget.includes('return createPortal(widget, document.body)'))
  assert.ok(styles.includes('--soc-assistant-max-height'))
  assert.ok(styles.includes('100dvh'))
  assert.ok(styles.includes('.soc-assistant-panel'))
  assert.ok(styles.includes('width: min(420px, calc(100vw - 2rem))'))
  assert.ok(styles.includes('width: min(360px, calc(100vw - 2rem))'))
  assert.ok(widget.includes('min-h-0 flex-auto space-y-3 overflow-y-auto'))
  assert.ok(widget.includes('shrink-0 items-center justify-between'))
  assert.ok(widget.includes('shrink-0 grid-cols'))
  assert.ok(widget.includes('aria-modal="false"'))
  assert.ok(widget.includes('aria-label="Minimize assistant"'))
  assert.ok(!widget.includes('const [minimized'))
})

test('assistant unread counts track assistant notices, not every telemetry event', () => {
  const widget = fs.readFileSync(path.join(UI_SRC, 'components/AssistantWidget.tsx'), 'utf8')
  const streamEffect = widget.slice(
    widget.indexOf('const source = new EventSource'),
    widget.indexOf('useEffect(() => {\n    if (!open) return'),
  )
  assert.ok(streamEffect.length > 0)
  assert.ok(!streamEffect.includes('setUnread'))
  assert.ok(widget.includes('sessionStorage.setItem(UNREAD_KEY'))
  assert.equal((widget.match(/if \(!openRef\.current\) setUnread/g) ?? []).length, 2)
})
