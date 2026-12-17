import { useMemo, useState } from 'react'
import { CheckCircle2, Search, X, XCircle } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { EmptyState, Panel } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import type { HealthResponse } from '../lib/types'

// Settings — read-only view of backend connectivity and operational status.
// NOTE: secrets (collector token, secret key, LLM keys) are NEVER fetched or stored in the
// frontend. Only non-sensitive, non-secret operational facts are displayed.

export default function Settings() {
  const health = useApi<HealthResponse>(() => api.health(), [], 10000)
  const assistant = useApi(() => api.assistantStatus(), [], 10000)
  const [search, setSearch] = useState('')
  const [categoryFilter, setCategoryFilter] = useState('')

  const needle = search.trim().toLowerCase()
  const matches = useMemo(
    () => (category: string, text: string) => {
      if (categoryFilter && categoryFilter !== category) return false
      if (!needle) return true
      return `${category} ${text}`.toLowerCase().includes(needle)
    },
    [categoryFilter, needle],
  )

  const endpoints = [
    ['GET /api/v1/health & /ready', true],
    ['GET /api/v1/collectors & /quarantined', true],
    ['GET /api/v1/events, /compact, /summary & /{event_uid}', true],
    ['GET /api/v1/stream (Live SSE)', true],
    ['POST /api/v1/search/parse & GET /search/suggestions', true],
    ['POST /api/v1/ingest/events & /raw-xml (collector auth)', true],
    ['POST /api/v1/collectors/heartbeat & /checkpoint-reset', true],
    ['GET /api/v1/detections & /findings', true],
    ['GET/PATCH /api/v1/alerts (persisted status/verdict)', true],
    ['GET/PATCH /api/v1/cases (status and notes)', true],
    ['GET /api/v1/attack-graph & /evidence & /detections/analytics', true],
    ['GET/POST /api/v1/reports & PDF export', true],
    ['GET/POST /api/v1/assistant (context, status, read-only investigate)', true],
    ['Analyst upload/parse endpoint (not exposed)', false],
    ['Host isolation, process termination, firewall changes (not exposed)', false],
  ] as const

  const filteredEndpoints = endpoints.filter(([ep]) => matches('endpoints', ep))
  const showBackend = matches('backend', 'Control-plane API Health status Backend version Database SQLite WAL mode Migration revision')
  const showEndpoints = (!categoryFilter || categoryFilter === 'endpoints') && filteredEndpoints.length > 0
  const showAi = matches('ai', `AI investigation provider Gemini ${assistant.data?.provider ?? ''} ${assistant.data?.model ?? ''}`)
  const showSecurity = matches('security', 'Security posture Evidence-first AI citations Response actions defusedxml Wildcard binds')
  const showAbout = matches('about', 'About SOC Prime independent Windows security monitoring')
  const anyVisible = showBackend || showEndpoints || showAi || showSecurity || showAbout

  return (
    <>
      <PageHeader title="Settings" subtitle="Backend connectivity, searchable capabilities, and operational status" />
      <PageBody>
        <Panel title="Search settings &amp; capabilities" dense className="mb-3">
          <div className="flex flex-wrap items-center gap-2 p-3">
            <div className="relative min-w-56 flex-1">
              <Search size={12} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                aria-label="Search settings"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search settings categories, endpoints, database, WAL mode, Gemini, security posture…"
                className="w-full rounded border border-[#2a3040] bg-[#0d1015] py-1.5 pl-8 pr-8 text-[12px] text-slate-200"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => setSearch('')}
                  aria-label="Clear settings search"
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-white"
                >
                  <X size={12} />
                </button>
              )}
            </div>
            <select
              aria-label="Filter settings category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1.5 text-[12px] text-slate-300"
            >
              <option value="">All categories</option>
              <option value="backend">Backend &amp; Database</option>
              <option value="endpoints">API Endpoints</option>
              <option value="ai">AI Provider</option>
              <option value="security">Security Posture</option>
              <option value="about">About</option>
            </select>
          </div>
        </Panel>

        {!anyVisible ? (
          <Panel dense>
            <EmptyState
              title="No matching settings found for these filters."
              message="Clear or adjust the settings search query or category filter."
            />
          </Panel>
        ) : (
          <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
            {showBackend && (
              <Panel title="Backend connection">
                <dl className="grid grid-cols-[170px_1fr] gap-x-3 gap-y-2 text-[12px]">
                  <dt className="text-slate-500">Control-plane API</dt>
                  <dd className="font-mono text-slate-300">http://127.0.0.1:8000 (proxied via /api)</dd>
                  <dt className="text-slate-500">Health status</dt>
                  <dd className="text-slate-300">
                    {health.data ? health.data.status : health.error ? 'unreachable' : 'checking…'}
                  </dd>
                  <dt className="text-slate-500">Backend version</dt>
                  <dd className="text-slate-300">{health.data?.version ?? '—'}</dd>
                  <dt className="text-slate-500">Database</dt>
                  <dd className="text-slate-300">{health.data?.database ?? '—'} (SQLite, WAL mode)</dd>
                  <dt className="text-slate-500">WAL mode</dt>
                  <dd className="text-slate-300">
                    {health.data ? (health.data.wal_mode ? 'enabled' : 'disabled') : '—'}
                  </dd>
                  <dt className="text-slate-500">Migration revision</dt>
                  <dd className="font-mono text-[11.5px] text-slate-300">
                    {health.data?.migration_version ?? '—'}
                  </dd>
                </dl>
              </Panel>
            )}

            {showEndpoints && (
              <Panel title="Available backend endpoints">
                <ul className="space-y-2 text-[12px]">
                  {filteredEndpoints.map(([ep, ok]) => (
                    <li key={ep} className="flex items-center gap-2">
                      {ok ? (
                        <CheckCircle2 size={13} className="text-green-400" />
                      ) : (
                        <XCircle size={13} className="text-slate-600" />
                      )}
                      <span className={`font-mono text-[11.5px] ${ok ? 'text-slate-300' : 'text-slate-500'}`}>
                        {ep}
                      </span>
                    </li>
                  ))}
                </ul>
                <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
                  Ingest and heartbeat routes are authenticated with the collector bearer token and are
                  used by the PowerShell collector only. The browser UI never stores, reads or transmits
                  that token or any other secret.
                </p>
              </Panel>
            )}

            {showAi && (
              <Panel title="AI investigation provider">
                <dl className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-2 text-[12px]">
                  <dt className="text-slate-500">Provider</dt>
                  <dd className="text-slate-300">{assistant.data?.provider ?? 'checking…'}</dd>
                  <dt className="text-slate-500">Readiness</dt>
                  <dd className="text-slate-300">
                    {assistant.error ? 'status unavailable' : assistant.data?.configured ? 'configured' : 'not configured'}
                  </dd>
                  <dt className="text-slate-500">Model</dt>
                  <dd className="text-slate-300">{assistant.data?.model ?? '—'}</dd>
                  <dt className="text-slate-500">Context sent</dt>
                  <dd className="text-slate-300">
                    {assistant.data?.configured
                      ? 'Minimized metadata; raw logs and command lines excluded'
                      : 'No external AI requests'}
                  </dd>
                </dl>
                <p className="mt-3 text-[10.5px] leading-relaxed text-slate-500">
                  API credentials stay in backend configuration and are never returned to the UI. Gemini
                  interactions use store=false. Generated analysis is a hypothesis; event and rule results
                  remain separately cited.
                </p>
              </Panel>
            )}

            {showSecurity && (
              <Panel title="Security posture">
                <ul className="space-y-1.5 text-[12px] text-slate-400">
                  <li>· Evidence-first: detection is rule-based; the LLM is never the primary detector.</li>
                  <li>· AI citations are checked against retrieved event IDs; model prose remains a hypothesis.</li>
                  <li>· Response actions require human authorization; no automatic containment.</li>
                  <li>· All log content is treated as untrusted input (defusedxml; no code execution).</li>
                  <li>· Wildcard binds (0.0.0.0 / ::) are rejected by backend configuration validation.</li>
                </ul>
              </Panel>
            )}

            {showAbout && (
              <Panel title="About">
                <p className="text-[12px] leading-relaxed text-slate-400">
                  SOC Prime is an independent, evidence-first Windows security monitoring and
                  investigation project for research and detection-engineering purposes. It is not
                  affiliated with or endorsed by any commercial entity of the same name.
                </p>
              </Panel>
            )}
          </div>
        )}
      </PageBody>
    </>
  )
}
