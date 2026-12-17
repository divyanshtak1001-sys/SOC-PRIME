import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Code2,
  Download,
  FileText,
  Plus,
  RefreshCw,
} from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { SmartFilterBar, type SmartFilterValues } from '../components/SmartFilterBar'
import { EmptyState, ErrorState, LoadingState, Panel, SeverityBadge, StatusBadge } from '../components/ui'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import type { ReportSummary } from '../lib/types'
import { fmtTimeShort, fmtUtc } from '../lib/format'

export default function Reports() {
  const [smartFilters, setSmartFilters] = useState<SmartFilterValues>({
    rawQuery: '',
    windowMinutes: 10080,
  })
  const [filterType, setFilterType] = useState('')
  const [reportType, setReportType] = useState('executive')
  const [windowMinutes, setWindowMinutes] = useState(1440)
  const [targetHost, setTargetHost] = useState('')
  const [targetCaseId, setTargetCaseId] = useState('')

  const searchTerm = smartFilters.search || smartFilters.report_id || ''
  const reports = useApi(
    () =>
      api.reports({
        search: searchTerm || undefined,
        report_type: filterType || undefined,
        host: smartFilters.host || smartFilters.host_contains || undefined,
        start_time: smartFilters.start_time,
        end_time: smartFilters.end_time,
      }),
    [
      searchTerm,
      filterType,
      smartFilters.host,
      smartFilters.host_contains,
      smartFilters.start_time,
      smartFilters.end_time,
    ],
    30000,
  )
  const summary = useApi(() => api.eventsSummary(60), [], 30000)
  const cases = useApi(() => api.cases(10080), [], 30000)

  const [selected, setSelected] = useState<Record<string, unknown> | null>(null)
  const [showRawJson, setShowRawJson] = useState(false)
  const [showTechEvidence, setShowTechEvidence] = useState(false)
  const [creating, setCreating] = useState(false)
  const [downloadError, setDownloadError] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [openingId, setOpeningId] = useState<string | null>(null)

  async function create() {
    setCreating(true)
    setActionError(null)
    try {
      const created = await api.createReport(reportType, windowMinutes, targetHost || undefined, {
        case_id: reportType === 'threat_case' && targetCaseId ? targetCaseId : undefined,
      })
      await reports.refresh(true)
      const full = await api.getReport(created.report_id)
      setSelected(full)
    } catch (error) {
      setActionError(error instanceof Error ? error.message : String(error))
    } finally {
      setCreating(false)
    }
  }

  async function open(report: ReportSummary) {
    setOpeningId(report.report_id)
    setActionError(null)
    setShowRawJson(false)
    try {
      setSelected(await api.getReport(report.report_id))
    } catch (error) {
      setActionError(error instanceof Error ? error.message : String(error))
    } finally {
      setOpeningId(null)
    }
  }

  function download() {
    if (!selected) return
    const link = document.createElement('a')
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(selected, null, 2)], { type: 'application/json' }),
    )
    link.href = url
    link.download = `${String(selected.report_id)}.json`
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 0)
  }

  async function downloadPdf() {
    if (!selected) return
    setDownloadError(null)
    try {
      const blob = await api.getReportPdf(String(selected.report_id))
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `${String(selected.report_id)}.pdf`
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 0)
    } catch (error) {
      setDownloadError(error instanceof Error ? error.message : String(error))
    }
  }

  useEffect(() => {
    const stream = new EventSource(api.streamUrl())
    stream.addEventListener('event', () => void reports.refresh(true))
    return () => stream.close()
  }, [reports.refresh])

  const activeHosts = summary.data?.active_hosts.map((h) => h.host) ?? []

  return (
    <>
      <PageHeader
        title="Reports"
        subtitle="Clear, executive-ready and analyst-verifiable security reports with PDF & JSON export"
        actions={
          <button
            onClick={() => void reports.refresh()}
            aria-label="Refresh reports"
            className="rounded border border-[#2a3040] p-1.5 text-slate-400 hover:text-white"
          >
            <RefreshCw size={13} />
          </button>
        }
      />
      <PageBody>
        {actionError && (
          <div role="alert" className="mb-2 rounded border border-red-500/30 bg-red-500/5 px-3 py-2 text-[11px] text-red-300">
            Report operation failed: {actionError}
          </div>
        )}

        <Panel title="Generate a security report" dense>
          <div className="flex flex-wrap items-center gap-2 p-3">
            <select
              aria-label="Report type"
              value={reportType}
              onChange={(event) => setReportType(event.target.value)}
              className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1.5 text-[12px] text-slate-300"
            >
              <option value="executive">Executive security summary</option>
              <option value="findings">Findings report</option>
              <option value="threat_case">Threat case report</option>
              <option value="timeline">Attack timeline report</option>
              <option value="alerts">Alerts report</option>
              <option value="host_activity">Host activity report</option>
              <option value="investigation">Investigation report</option>
            </select>
            <select
              aria-label="Report time range"
              value={windowMinutes}
              onChange={(event) => setWindowMinutes(Number(event.target.value))}
              className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1.5 text-[12px] text-slate-300"
            >
              <option value={60}>Last hour</option>
              <option value={360}>Last 6 hours</option>
              <option value={1440}>Last 24 hours</option>
              <option value={10080}>Last 7 days</option>
            </select>
            <select
              aria-label="Target host"
              value={targetHost}
              onChange={(e) => setTargetHost(e.target.value)}
              className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1.5 text-[12px] text-slate-300"
            >
              <option value="">All monitored hosts</option>
              {activeHosts.map((h) => (
                <option key={h} value={h}>
                  {h}
                </option>
              ))}
            </select>
            {reportType === 'threat_case' && (
              <select
                aria-label="Target threat case"
                value={targetCaseId}
                onChange={(e) => setTargetCaseId(e.target.value)}
                className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1.5 text-[12px] text-slate-300"
              >
                <option value="">All cases in window</option>
                {(cases.data ?? []).map((c) => (
                  <option key={c.case_id} value={c.case_id}>
                    {c.classification} ({c.host})
                  </option>
                ))}
              </select>
            )}
            <button
              disabled={creating}
              onClick={() => void create()}
              className="inline-flex items-center gap-1.5 rounded bg-[#51469a] px-3 py-1.5 text-[11.5px] font-medium text-white hover:bg-[#6255b5] disabled:opacity-50"
            >
              <Plus size={13} />
              {creating ? 'Generating…' : 'Generate report'}
            </button>
          </div>
        </Panel>

        <Panel className="mt-3" title={`Saved reports · ${reports.data?.length ?? 0}`} dense>
          <SmartFilterBar
            module="reports"
            placeholder="Search saved reports by title, category, host, or report ID…"
            values={smartFilters}
            onChange={setSmartFilters}
            onClearAll={() => {
              setSmartFilters({ rawQuery: '', windowMinutes: 10080 })
              setFilterType('')
            }}
            showTimeControls={true}
            extraControls={
              <select
                aria-label="Filter report category"
                value={filterType}
                onChange={(e) => setFilterType(e.target.value)}
                className="rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-[11px] text-slate-300"
              >
                <option value="">All report types</option>
                <option value="executive">Executive</option>
                <option value="findings">Findings</option>
                <option value="threat_case">Threat case</option>
                <option value="timeline">Timeline</option>
                <option value="alerts">Alerts</option>
                <option value="host_activity">Host activity</option>
                <option value="investigation">Investigation</option>
              </select>
            }
          />

          {reports.loading && !reports.data ? (
            <LoadingState label="Loading saved reports…" />
          ) : reports.error ? (
            <ErrorState error={reports.error} onRetry={() => void reports.refresh()} />
          ) : !reports.data?.length ? (
            <EmptyState
              title="No matching reports found for these filters."
              message="Generate a report above or adjust your search filters to view saved reports."
              icon={<FileText size={28} />}
            />
          ) : (
            <div className="divide-y divide-[#1c212c]">
              {reports.data.map((report) => (
                <button
                  key={report.report_id}
                  onClick={() => void open(report)}
                  disabled={openingId === report.report_id}
                  aria-busy={openingId === report.report_id}
                  className={`flex w-full flex-wrap items-center justify-between gap-2 px-3 py-3 text-left hover:bg-[#161a22] disabled:opacity-60 ${
                    selected?.report_id === report.report_id ? 'bg-[#1a1830]/60' : ''
                  }`}
                >
                  <span>
                    <span className="block text-[12.5px] font-medium text-slate-200">{report.title}</span>
                    <span className="text-[10.5px] text-slate-500">
                      {report.report_id} · {report.report_type.replaceAll('_', ' ')}
                      {report.host ? ` · ${report.host}` : ''} · {fmtTimeShort(report.created_at_utc)}
                    </span>
                  </span>
                  <span className="text-[11px] text-slate-400">
                    {report.findings_count} findings · {report.evidence_count} evidence refs
                  </span>
                </button>
              ))}
            </div>
          )}
        </Panel>

        {downloadError && (
          <div role="alert" className="mt-2 text-[11px] text-red-300">
            Report export failed: {downloadError}
          </div>
        )}

        {selected && (
          <Panel
            className="mt-3"
            title={String(selected.title ?? 'Report details')}
            actions={
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => setShowRawJson((v) => !v)}
                  className="inline-flex items-center gap-1 rounded border border-[#2a3040] px-2 py-0.5 text-[11px] text-slate-300 hover:text-white"
                >
                  <Code2 size={12} /> {showRawJson ? 'Formatted view' : 'Raw JSON'}
                </button>
                <button
                  onClick={download}
                  aria-label="Download JSON report"
                  className="inline-flex items-center gap-1 rounded border border-[#2a3040] px-2 py-0.5 text-[11px] text-[#aaa0fb] hover:border-[#7c6cf6]"
                >
                  <Download size={12} /> JSON
                </button>
                <button
                  onClick={() => void downloadPdf()}
                  aria-label="Download PDF report"
                  className="inline-flex items-center gap-1 rounded bg-[#51469a] px-2.5 py-0.5 text-[11px] text-white hover:bg-[#6255b5]"
                >
                  <Download size={12} /> PDF
                </button>
              </div>
            }
          >
            {showRawJson ? (
              <pre className="max-h-[600px] overflow-auto whitespace-pre-wrap break-words p-3 text-[10.5px] leading-relaxed text-slate-300">
                {JSON.stringify(selected, null, 2)}
              </pre>
            ) : (
              <StructuredReportView
                report={selected}
                showTechEvidence={showTechEvidence}
                onToggleTechEvidence={() => setShowTechEvidence((v) => !v)}
              />
            )}
          </Panel>
        )}
      </PageBody>
    </>
  )
}

function StructuredReportView({
  report,
  showTechEvidence,
  onToggleTechEvidence,
}: {
  report: Record<string, unknown>
  showTechEvidence: boolean
  onToggleTechEvidence: () => void
}) {
  const exec = (report.executive_summary ?? {}) as Record<string, unknown>
  const scope = (report.investigation_scope ?? {}) as Record<string, unknown>
  const keyFindings = (report.key_findings ?? []) as Record<string, unknown>[]
  const timeline = (report.attack_timeline ?? report.timeline ?? []) as Record<string, unknown>[]
  const risk = (report.risk_assessment ?? {}) as Record<string, unknown>
  const actions = (report.recommended_actions ?? []) as Record<string, unknown>[]
  const tech = (report.technical_evidence ?? {}) as Record<string, unknown>
  const limitations = (report.limitations ?? []) as string[]

  return (
    <div className="space-y-4 text-[12px] text-slate-300">
      {/* A. Executive Summary */}
      <section className="rounded-md border border-[#252b39] bg-[#0f1218] p-3.5">
        <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#b3a7ff]">
          A. Executive Summary
        </h3>
        {exec.overall_assessment ? (
          <div className="mt-2 space-y-2 leading-relaxed">
            <p className="text-[12.5px] font-medium text-slate-100">{String(exec.overall_assessment)}</p>
            <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
              <div>
                <span className="text-[10.5px] font-semibold uppercase text-slate-500">What was investigated</span>
                <p className="text-slate-300">{String(exec.what_was_investigated ?? '')}</p>
              </div>
              <div>
                <span className="text-[10.5px] font-semibold uppercase text-slate-500">What was observed</span>
                <p className="text-slate-300">{String(exec.what_was_observed ?? '')}</p>
              </div>
            </div>
            <div
              className={`rounded border px-2.5 py-1.5 text-[11.5px] ${
                exec.significant_concern_identified
                  ? 'border-amber-400/30 bg-amber-400/5 text-amber-200'
                  : 'border-emerald-400/25 bg-emerald-400/5 text-emerald-200'
              }`}
            >
              <strong>Security concern:</strong> {String(exec.significant_concern_summary ?? '')}
            </div>
            {Array.isArray(exec.what_requires_attention) && exec.what_requires_attention.length > 0 && (
              <div>
                <span className="text-[10.5px] font-semibold uppercase text-slate-500">What requires attention</span>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-slate-300">
                  {exec.what_requires_attention.map((item, idx) => (
                    <li key={idx}>{String(item)}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        ) : (
          <p className="mt-2 text-slate-300">{String(report.summary ?? '')}</p>
        )}
      </section>

      {/* B. Investigation Scope */}
      <section className="rounded-md border border-[#252b39] bg-[#0f1218] p-3.5">
        <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#b3a7ff]">
          B. Investigation Scope
        </h3>
        <dl className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <ScopeCell label="Report ID" value={String(scope.report_id ?? report.report_id ?? '')} mono />
          <ScopeCell label="Generated (UTC)" value={fmtUtc(String(scope.generated_at_utc ?? report.created_at_utc ?? ''))} />
          <ScopeCell
            label="Period"
            value={`${fmtTimeShort(String(scope.period_start_utc ?? report.start_time_utc ?? ''))} – ${fmtTimeShort(String(scope.period_end_utc ?? report.end_time_utc ?? ''))}`}
          />
          <ScopeCell label="Monitored host" value={String(scope.monitored_host ?? 'All hosts')} />
          <ScopeCell
            label="Events evaluated"
            value={`${Number(scope.events_evaluated ?? 0).toLocaleString()} / ${Number(scope.total_eligible_events ?? 0).toLocaleString()}`}
          />
          <ScopeCell label="Findings" value={String(scope.findings_count ?? report.findings_count ?? 0)} />
          <ScopeCell label="Alerts / Cases" value={`${scope.alerts_count ?? 0} alerts · ${scope.threat_cases_count ?? 0} cases`} />
          <ScopeCell
            label="Data sources"
            value={Array.isArray(scope.data_sources_examined) && scope.data_sources_examined.length ? scope.data_sources_examined.join(', ') : 'None observed'}
          />
        </dl>
      </section>

      {/* C. Key Findings */}
      <section className="rounded-md border border-[#252b39] bg-[#0f1218] p-3.5">
        <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#b3a7ff]">
          C. Key Findings ({keyFindings.length})
        </h3>
        {keyFindings.length === 0 ? (
          <p className="mt-2 text-slate-400">No deterministic security findings matched within this report scope.</p>
        ) : (
          <div className="mt-2 space-y-3">
            {keyFindings.map((kf, idx) => {
              const evList = (kf.supporting_evidence ?? []) as Record<string, unknown>[]
              return (
                <article key={String(kf.alert_uid ?? idx)} className="rounded border border-[#232836] bg-[#12151c] p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-semibold text-slate-100">{String(kf.title)}</div>
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={String(kf.severity_raw ?? kf.severity ?? 'informational')} />
                      <StatusBadge status={String(kf.status ?? 'new')} />
                    </div>
                  </div>
                  <p className="mt-1.5 text-slate-200">{String(kf.what_happened ?? '')}</p>
                  <p className="mt-1 text-slate-400">
                    <strong className="text-slate-300">Why it matters:</strong> {String(kf.why_it_matters ?? '')}
                  </p>
                  <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-400">
                    <span>Host: <strong className="text-slate-200">{String(kf.affected_host ?? '—')}</strong></span>
                    {Boolean(kf.affected_user) && <span>User: <strong className="text-slate-200">{String(kf.affected_user)}</strong></span>}
                    <span>Confidence: {String(kf.confidence_explanation ?? `${kf.confidence_pct ?? 0}%`)}</span>
                    <span>First: {fmtTimeShort(String(kf.first_observed_utc ?? ''))}</span>
                    <span>Last: {fmtTimeShort(String(kf.last_observed_utc ?? ''))}</span>
                  </div>
                  <div className="mt-2 rounded bg-[#0d1015] px-2.5 py-1.5 text-[11px] text-emerald-200/90">
                    <strong>Recommended action:</strong> {String(kf.recommended_action ?? '')}
                  </div>
                  {evList.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5 text-[10px]">
                      <span className="text-slate-500">Evidence:</span>
                      {evList.slice(0, 6).map((ev) => (
                        <Link
                          key={String(ev.event_uid)}
                          to={`/investigation?event_uid=${encodeURIComponent(String(ev.event_uid))}`}
                          className="rounded border border-[#2a3040] bg-[#0f1218] px-1.5 py-0.5 font-mono text-[#aaa0fb] hover:underline"
                        >
                          {String(ev.event_uid).slice(0, 16)}… (EID {String(ev.event_id)})
                        </Link>
                      ))}
                    </div>
                  )}
                </article>
              )
            })}
          </div>
        )}
      </section>

      {/* D. Attack Timeline */}
      <section className="rounded-md border border-[#252b39] bg-[#0f1218] p-3.5">
        <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#b3a7ff]">
          D. Attack Timeline ({timeline.length} events)
        </h3>
        {timeline.length === 0 ? (
          <p className="mt-2 text-slate-400">No events recorded in the timeline for this scope.</p>
        ) : (
          <div className="mt-2 max-h-72 overflow-auto">
            <table className="w-full text-left text-[11px]">
              <thead className="border-b border-[#232836] text-[10px] uppercase text-slate-500">
                <tr>
                  <th className="py-1.5 pr-2">Time (UTC)</th>
                  <th className="py-1.5 pr-2">Event ID</th>
                  <th className="py-1.5 pr-2">Source / Channel</th>
                  <th className="py-1.5 pr-2">Entities</th>
                  <th className="py-1.5">Activity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c212c]">
                {timeline.slice(0, 100).map((ev, idx) => (
                  <tr key={String(ev.event_uid ?? idx)}>
                    <td className="whitespace-nowrap py-1.5 pr-2 font-mono text-[10px] text-slate-400">
                      {fmtUtc(String(ev.event_time_utc ?? ''))}
                    </td>
                    <td className="whitespace-nowrap py-1.5 pr-2 font-mono text-[#aaa0fb]">
                      {String(ev.event_id)}
                    </td>
                    <td className="py-1.5 pr-2 text-slate-300">
                      {String(ev.provider ?? '')} · {String(ev.channel ?? '')}
                    </td>
                    <td className="py-1.5 pr-2 text-slate-400">
                      {Array.isArray(ev.related_entities) && ev.related_entities.length
                        ? ev.related_entities.join(', ')
                        : String(ev.host ?? '')}
                    </td>
                    <td className="py-1.5 text-slate-200">{String(ev.summary ?? '')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* E. Risk Assessment */}
      <section className="rounded-md border border-[#252b39] bg-[#0f1218] p-3.5">
        <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#b3a7ff]">
          E. Risk Assessment — Overall: {String(risk.overall_risk_level ?? 'Informational')}
        </h3>
        <p className="mt-1.5 text-slate-200">{String(risk.potential_impact ?? '')}</p>
        <div className="mt-2.5 grid grid-cols-1 gap-2.5 md:grid-cols-2">
          <RiskList title="Confirmed observations" items={(risk.confirmed_observations ?? []) as string[]} tone="ok" />
          <RiskList title="Suspicious behavior" items={(risk.suspicious_behavior ?? []) as string[]} tone="warn" />
          <RiskList
            title="AI-generated hypotheses"
            items={
              Array.isArray(risk.ai_generated_hypotheses) && risk.ai_generated_hypotheses.length
                ? (risk.ai_generated_hypotheses as string[])
                : ['None — this report relies exclusively on deterministic evidence.']
            }
            tone="muted"
          />
          <RiskList title="Unverified conclusions" items={(risk.unverified_conclusions ?? []) as string[]} tone="muted" />
        </div>
      </section>

      {/* F. Recommended Actions */}
      <section className="rounded-md border border-[#252b39] bg-[#0f1218] p-3.5">
        <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#b3a7ff]">
          F. Recommended Actions
        </h3>
        <div className="mt-2 space-y-2">
          {actions.map((act, idx) => (
            <div key={idx} className="rounded border border-[#232836] bg-[#12151c] p-2.5">
              <div className="flex items-center gap-2">
                <span className="rounded border border-[#3d366d] bg-[#1c1836] px-1.5 py-0.5 text-[10px] font-semibold text-[#d0c9ff]">
                  {String(act.priority ?? 'P2')}
                </span>
                <span className="font-medium text-slate-100">{String(act.action ?? '')}</span>
              </div>
              <div className="mt-1 text-[11px] text-slate-400">
                <strong>Why it matters:</strong> {String(act.why_it_matters ?? '')} ·{' '}
                <strong>Expected outcome:</strong> {String(act.expected_outcome ?? '')}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* G. Technical Evidence (Expandable) */}
      <section className="rounded-md border border-[#252b39] bg-[#0f1218] p-3.5">
        <button
          type="button"
          onClick={onToggleTechEvidence}
          className="flex w-full items-center justify-between text-left"
        >
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#b3a7ff]">
            G. Technical Evidence ({((tech.event_references as unknown[]) ?? []).length} event refs)
          </h3>
          <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
            {showTechEvidence ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
            {showTechEvidence ? 'Hide' : 'Expand technical details'}
          </span>
        </button>
        {showTechEvidence && (
          <div className="mt-3 space-y-3 text-[11px]">
            {Array.isArray(tech.mitre_attack_techniques) && tech.mitre_attack_techniques.length > 0 && (
              <div>
                <span className="text-slate-500">MITRE ATT&amp;CK: </span>
                <span className="font-mono text-[#aaa0fb]">{tech.mitre_attack_techniques.join(', ')}</span>
              </div>
            )}
            <pre className="max-h-72 overflow-auto rounded border border-[#232836] bg-[#0d1015] p-2.5 font-mono text-[10px] text-slate-300">
              {JSON.stringify(tech, null, 2)}
            </pre>
          </div>
        )}
      </section>

      {/* H. Limitations */}
      <section className="rounded-md border border-amber-400/25 bg-amber-400/5 p-3.5">
        <h3 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-amber-300">
          <AlertTriangle size={12} /> H. Limitations &amp; Coverage Disclosures
        </h3>
        <ul className="mt-2 list-disc space-y-1 pl-4 text-[11.5px] text-amber-100/90">
          {limitations.map((lim, idx) => (
            <li key={idx}>{lim}</li>
          ))}
        </ul>
      </section>
    </div>
  )
}

function ScopeCell({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded border border-[#232836] bg-[#12151c] p-2">
      <dt className="text-[10px] uppercase tracking-wider text-slate-500">{label}</dt>
      <dd className={`mt-0.5 break-all text-[11px] text-slate-200 ${mono ? 'font-mono' : ''}`}>{value}</dd>
    </div>
  )
}

function RiskList({ title, items, tone }: { title: string; items: string[]; tone: 'ok' | 'warn' | 'muted' }) {
  const cls =
    tone === 'ok' ? 'text-emerald-300' : tone === 'warn' ? 'text-amber-300' : 'text-slate-400'
  return (
    <div className="rounded border border-[#232836] bg-[#12151c] p-2.5">
      <div className={`text-[10.5px] font-semibold uppercase tracking-wider ${cls}`}>{title}</div>
      <ul className="mt-1 list-disc space-y-1 pl-4 text-[11px] text-slate-300">
        {items.map((item, idx) => (
          <li key={idx}>{item}</li>
        ))}
      </ul>
    </div>
  )
}
