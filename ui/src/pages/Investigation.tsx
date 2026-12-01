import { FlaskConical, BrainCircuit, ClipboardList } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { AiBadge, EmptyState, Panel, VerifiedBadge } from '../components/ui'
import { CaseDrawer, type ThreatCase } from './ThreatCases'
import { useState } from 'react'

// Investigation panel page — the right-side investigator view from the reference design.
// It is driven entirely by threat-case data; with no cases API yet it shows an honest empty
// state plus the workflow definition. AI-generated content is always visually separated
// from verified telemetry using AiBadge / VerifiedBadge.

const WORKFLOW = [
  { step: 'Detection', detail: 'Deterministic Sigma + stateful rules evaluate stored events — the LLM is never the primary detector.' },
  { step: 'Correlation', detail: 'Related alerts and entities (accounts by SID, hosts) are grouped into a threat case with immutable evidence snapshots.' },
  { step: 'AI investigation', detail: 'The bounded, read-only LLM layer produces structured hypotheses; it cannot execute queries or mutate data.' },
  { step: 'Code verification', detail: 'Every factual claim is re-checked against the stored raw event cited by event_uid before presentation.' },
  { step: 'Human authorization', detail: 'No response action executes automatically — analysts approve every containment step.' },
]

export default function Investigation() {
  const [previewCase, setPreviewCase] = useState<ThreatCase | null>(null)

  return (
    <>
      <PageHeader
        title="Investigation"
        subtitle="AI-assisted, evidence-verified case investigation panel"
      />
      <PageBody>
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
          <Panel title="Active investigations" className="xl:col-span-2" dense>
            <EmptyState
              title="No active investigations"
              message="Investigations begin from threat cases, which are produced by the correlation engine from related alerts. No threat cases exist yet because the detection and correlation engines are pending backend phases. Once a case exists, its full investigation — summary, evidence-backed findings, related alerts, MITRE mapping, confidence and hypotheses — opens here and in the case detail drawer."
              icon={<FlaskConical size={28} />}
            />
          </Panel>

          <div className="space-y-3">
            <Panel title="Investigation workflow" dense>
              <ol className="divide-y divide-[#1c212c]">
                {WORKFLOW.map((w, i) => (
                  <li key={w.step} className="flex gap-3 px-3 py-2.5">
                    <span className="tabular flex h-5 w-5 shrink-0 items-center justify-center rounded bg-[#7c6cf6]/15 text-[11px] font-semibold text-[#b3a7ff] ring-1 ring-[#7c6cf6]/30">
                      {i + 1}
                    </span>
                    <div>
                      <div className="text-[12.5px] font-medium text-slate-200">{w.step}</div>
                      <div className="mt-0.5 text-[11px] leading-snug text-slate-500">{w.detail}</div>
                    </div>
                  </li>
                ))}
              </ol>
            </Panel>

            <Panel title="Content provenance legend" dense>
              <div className="space-y-2 px-3 py-3 text-[11.5px]">
                <div className="flex items-center gap-2">
                  <VerifiedBadge />
                  <span className="text-slate-300">
                    Directly matched against immutable stored event data — field-level verified.
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <AiBadge />
                  <span className="text-slate-300">
                    AI-generated judgment (hypothesis, summary, recommendation) — not verified
                    telemetry; always subject to analyst review.
                  </span>
                </div>
              </div>
            </Panel>

            <Panel title="Tools available to the AI (read-only)" dense>
              <ul className="space-y-1.5 px-3 py-3 text-[11.5px] text-slate-400">
                <li className="flex items-center gap-2"><ClipboardList size={12} className="text-slate-600" /> Search stored events by entity, time range and channel</li>
                <li className="flex items-center gap-2"><ClipboardList size={12} className="text-slate-600" /> Read alert and case evidence snapshots</li>
                <li className="flex items-center gap-2"><ClipboardList size={12} className="text-slate-600" /> Read asset and account policy configs</li>
                <li className="flex items-center gap-2"><BrainCircuit size={12} className="text-slate-600" /> No write access, no containment, no arbitrary code execution</li>
              </ul>
            </Panel>
          </div>
        </div>
      </PageBody>

      {/* Preview: the case investigator drawer renders from real case data only */}
      {previewCase && <CaseDrawer tc={previewCase} onClose={() => setPreviewCase(null)} />}
    </>
  )
}
