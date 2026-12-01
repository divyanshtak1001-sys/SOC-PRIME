import { useState } from 'react'
import { Shield } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { EmptyState, Panel, SeverityBadge, StatusBadge } from '../components/ui'
import { Drawer } from './LiveMonitoring'
import { fmtTimeShort } from '../lib/format'
import { AiBadge, VerifiedBadge } from '../components/ui'

// THREAT CASE ENGINE STATUS: case creation lives in trace_soc/cases (correlation engine),
// which is a planned, unimplemented phase. No cases endpoint exists. This page ships the full
// case workflow UI (case table + detail drawer with evidence timeline, MITRE mapping and the
// verified-facts vs AI-judgment split) against an empty store. It renders only real data.

export interface ThreatCase {
  case_id: string
  classification: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  confidence: number
  accounts: string[]
  hosts: string[]
  first_observed_utc: string
  last_observed_utc: string
  related_alert_ids: string[]
  evidence: EvidenceItem[]
  mitre: { tactic: string; technique: string; id: string }[]
  status: 'open' | 'in_review' | 'resolved' | 'escalated'
  ai_result?: AiResult
}

export interface EvidenceItem {
  event_uid: string
  timestamp_utc: string
  host: string
  summary: string
  verified: boolean
}

export interface AiResult {
  summary: string
  findings: { claim: string; verified: boolean; citation_event_uid?: string }[]
  hypotheses: string[]
  next_steps: string[]
  mitre: { tactic: string; technique: string; id: string }[]
  confidence: number
}

const SAMPLE_MITRE_PLACEHOLDER = false // never render fabricated case data

export default function ThreatCases() {
  const [cases] = useState<ThreatCase[]>([]) // populated by the cases API when implemented
  const [selected, setSelected] = useState<ThreatCase | null>(null)

  return (
    <>
      <PageHeader
        title="Threat Cases"
        subtitle="Correlated investigations built from related alerts and evidence"
      />
      <PageBody>
        <Panel dense>
          {cases.length === 0 ? (
            <EmptyState
              title="No threat cases"
              message="Threat cases are created by the correlation engine, which groups related detection alerts and entities (accounts keyed by SID, hosts) into cohesive investigations with immutable evidence snapshots. trace_soc/cases is a planned phase and no cases API is exposed yet. The complete case investigator — evidence timeline, MITRE ATT&CK mapping, AI findings with per-claim verification, hypotheses and next steps — is implemented on this page and activates when real cases exist. No cases are fabricated."
              icon={<Shield size={28} />}
            />
          ) : (
            <table className="w-full text-left text-[12px]">
              <thead>
                <tr className="border-b border-[#232836] text-[10.5px] uppercase tracking-wider text-slate-500">
                  <th className="px-3 py-2">Case ID</th>
                  <th className="px-3 py-2">Classification</th>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Accounts</th>
                  <th className="px-3 py-2">Hosts</th>
                  <th className="px-3 py-2">First seen</th>
                  <th className="px-3 py-2">Last seen</th>
                  <th className="px-3 py-2">Alerts</th>
                  <th className="px-3 py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c212c]">
                {cases.map((c) => (
                  <tr key={c.case_id} className="cursor-pointer hover:bg-[#161a22]" onClick={() => setSelected(c)}>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-400">{c.case_id}</td>
                    <td className="px-3 py-2 text-slate-200">{c.classification}</td>
                    <td className="px-3 py-2"><SeverityBadge severity={c.severity} /></td>
                    <td className="px-3 py-2 text-slate-300">{c.accounts.join(', ')}</td>
                    <td className="px-3 py-2 text-slate-300">{c.hosts.join(', ')}</td>
                    <td className="px-3 py-2 tabular text-slate-400">{fmtTimeShort(c.first_observed_utc)}</td>
                    <td className="px-3 py-2 tabular text-slate-400">{fmtTimeShort(c.last_observed_utc)}</td>
                    <td className="px-3 py-2 tabular text-slate-300">{c.related_alert_ids.length}</td>
                    <td className="px-3 py-2"><StatusBadge status={c.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      </PageBody>

      {selected && <CaseDrawer tc={selected} onClose={() => setSelected(null)} />}
    </>
  )
}

export function CaseDrawer({ tc, onClose }: { tc: ThreatCase; onClose: () => void }) {
  return (
    <Drawer title={`Threat case ${tc.case_id}`} onClose={onClose}>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <SeverityBadge severity={tc.severity} />
        <StatusBadge status={tc.status} />
        <span className="text-[11px] text-slate-500">confidence {(tc.confidence * 100).toFixed(0)}%</span>
      </div>

      <Section title="Case metadata">
        <MetaGrid
          rows={[
            ['Classification', tc.classification],
            ['Affected accounts', tc.accounts.join(', ') || '—'],
            ['Affected hosts', tc.hosts.join(', ') || '—'],
            ['First observed', fmtTimeShort(tc.first_observed_utc)],
            ['Last observed', fmtTimeShort(tc.last_observed_utc)],
            ['Related alerts', String(tc.related_alert_ids.length)],
            ['Investigation status', tc.status.replace('_', ' ')],
          ]}
        />
      </Section>

      <Section title="MITRE ATT&CK mapping (rule-derived)">
        {tc.mitre.length === 0 ? (
          <p className="text-[11.5px] text-slate-500">No mapping recorded from detection rules yet.</p>
        ) : (
          <ul className="space-y-1">
            {tc.mitre.map((m) => (
              <li key={m.id} className="rounded border border-[#232836] bg-[#0f1218] px-2 py-1.5 text-[11.5px]">
                <span className="font-mono text-[#9d8ffb]">{m.id}</span>{' '}
                <span className="text-slate-200">{m.technique}</span>{' '}
                <span className="text-slate-500">· {m.tactic}</span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="Evidence timeline (verified facts)">
        {tc.evidence.length === 0 ? (
          <p className="text-[11.5px] text-slate-500">No evidence snapshot attached.</p>
        ) : (
          <ol className="relative ml-2 border-l border-[#2a3040]">
            {tc.evidence.map((e) => (
              <li key={e.event_uid} className="mb-3 ml-3">
                <span
                  className={`absolute -left-[5px] mt-1 h-2.5 w-2.5 rounded-full ${
                    e.verified ? 'bg-green-400' : 'bg-amber-400'
                  }`}
                />
                <div className="flex items-center gap-2">
                  <span className="tabular font-mono text-[11px] text-slate-400">{fmtTimeShort(e.timestamp_utc)}</span>
                  {e.verified ? <VerifiedBadge /> : <AiBadge label="unverified" />}
                </div>
                <div className="mt-0.5 text-[12px] text-slate-200">{e.summary}</div>
                <div className="font-mono text-[10.5px] text-slate-500">
                  {e.host} · {e.event_uid}
                </div>
              </li>
            ))}
          </ol>
        )}
      </Section>

      <Section title="AI investigation result">
        {!tc.ai_result ? (
          <p className="text-[11.5px] text-slate-500">
            No AI investigation has run for this case. The LLM investigation layer
            (trace_soc/llm) is a planned phase and never acts as the primary detector.
          </p>
        ) : (
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <AiBadge />
              <span className="text-[11px] text-slate-500">
                model confidence {(tc.ai_result.confidence * 100).toFixed(0)}% — every factual claim is
                re-verified against stored events by code before presentation
              </span>
            </div>
            <p className="rounded border border-amber-400/20 bg-amber-400/5 p-2.5 text-[12px] leading-relaxed text-amber-100/85">
              {tc.ai_result.summary}
            </p>
            <div>
              <h5 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Findings (per-claim verification)
              </h5>
              <ul className="space-y-1.5">
                {tc.ai_result.findings.map((f, i) => (
                  <li key={i} className="flex items-start gap-2 rounded border border-[#232836] bg-[#0f1218] px-2 py-1.5">
                    {f.verified ? <VerifiedBadge /> : <AiBadge label="hypothesis" />}
                    <span className="text-[12px] leading-relaxed text-slate-200">{f.claim}</span>
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <h5 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Unverified hypotheses
              </h5>
              <ul className="list-disc space-y-1 pl-5 text-[12px] text-slate-300">
                {tc.ai_result.hypotheses.map((h, i) => (
                  <li key={i}>{h}</li>
                ))}
              </ul>
            </div>
            <div>
              <h5 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Recommended next steps
              </h5>
              <ol className="list-decimal space-y-1 pl-5 text-[12px] text-slate-300">
                {tc.ai_result.next_steps.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ol>
            </div>
          </div>
        )}
      </Section>
    </Drawer>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="mb-4">
      <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">{title}</h4>
      {children}
    </div>
  )
}

function MetaGrid({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="grid grid-cols-[140px_1fr] gap-x-3 gap-y-1.5 rounded-md border border-[#232836] bg-[#0f1218] p-3">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-[11px] text-slate-500">{k}</dt>
          <dd className="text-[11.5px] text-slate-300">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

export { SAMPLE_MITRE_PLACEHOLDER }
