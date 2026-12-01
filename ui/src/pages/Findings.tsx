import { ScanSearch } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { EmptyState, Panel } from '../components/ui'

export default function Findings() {
  return (
    <>
      <PageHeader title="Findings" subtitle="Detection findings produced by deterministic rules" />
      <PageBody>
        <Panel dense>
          <EmptyState
            title="No findings — detection engine pending"
            message="Findings are single-event or stateful rule matches emitted by the deterministic detection engine (trace_soc/detect — a planned backend phase). No findings API exists yet, so this page cannot show real data. When the engine runs, each finding lists the triggering rule, matched event UIDs, affected account/host, severity and its direct link to the source evidence. Nothing is simulated."
            icon={<ScanSearch size={28} />}
          />
        </Panel>
      </PageBody>
    </>
  )
}
