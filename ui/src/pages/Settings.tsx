import { CheckCircle2, XCircle } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { Panel } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import type { HealthResponse } from '../lib/types'

// Settings — read-only view of backend connectivity and operational status.
// NOTE: secrets (collector token, secret key, LLM keys) are NEVER fetched or stored in the
// frontend. Only non-sensitive, non-secret operational facts are displayed.

export default function Settings() {
  const health = useApi<HealthResponse>(() => api.health(), [], 10000)

  return (
    <>
      <PageHeader title="Settings" subtitle="Backend connectivity and operational status" />
      <PageBody>
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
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
            </dl>
          </Panel>

          <Panel title="Available backend endpoints">
            <ul className="space-y-2 text-[12px]">
              {[
                ['GET /api/v1/health', true],
                ['GET /api/v1/collectors', true],
                ['GET /api/v1/collectors/quarantined', true],
                ['POST /api/v1/ingest/events (collector token)', true],
                ['POST /api/v1/ingest/raw-xml (collector token)', true],
                ['POST /api/v1/collectors/heartbeat (collector token)', true],
                ['POST /api/v1/collectors/checkpoint-reset (collector token)', true],
                ['Event query / search API', false],
                ['Alerts, findings, cases, reports APIs', false],
              ].map(([ep, ok]) => (
                <li key={ep as string} className="flex items-center gap-2">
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

          <Panel title="Security posture">
            <ul className="space-y-1.5 text-[12px] text-slate-400">
              <li>· Evidence-first: detection is rule-based; the LLM is never the primary detector.</li>
              <li>· Every AI factual claim is verified against stored events before display.</li>
              <li>· Response actions require human authorization; no automatic containment.</li>
              <li>· All log content is treated as untrusted input (defusedxml; no code execution).</li>
              <li>· Wildcard binds (0.0.0.0 / ::) are rejected by backend configuration validation.</li>
            </ul>
          </Panel>

          <Panel title="About">
            <p className="text-[12px] leading-relaxed text-slate-400">
              SOC Prime is an independent, evidence-first Windows security monitoring and
              investigation project for research and detection-engineering purposes. It is not
              affiliated with or endorsed by any commercial entity of the same name.
            </p>
          </Panel>
        </div>
      </PageBody>
    </>
  )
}
