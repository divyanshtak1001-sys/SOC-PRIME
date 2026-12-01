import { FileText } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { EmptyState, Panel } from '../components/ui'

export default function Reports() {
  return (
    <>
      <PageHeader title="Reports" subtitle="Investigation and incident summary generation" />
      <PageBody>
        <Panel dense>
          <EmptyState
            title="No reports available"
            message="Report generation lives in trace_soc/reports, a planned backend phase. Reports will be composed from verified threat-case evidence and detection output — with every factual claim validated against stored events before inclusion. Until that phase lands there are no reports to list, and none are generated on the fly with unverified content."
            icon={<FileText size={28} />}
          />
        </Panel>
      </PageBody>
    </>
  )
}
