import { BarChart3 } from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { EmptyState, Panel } from '../components/ui'

export default function DetectionAnalytics() {
  return (
    <>
      <PageHeader
        title="Detection Analytics"
        subtitle="Rule coverage, match rates and tuning metrics"
      />
      <PageBody>
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
          <Panel title="Rule coverage" dense>
            <EmptyState
              title="No rule data"
              message="Detection rules (Sigma and stateful) are defined in the detections/ directory with tests, but the evaluation engine has not been implemented. Rule-level match statistics will appear here once the engine executes rules against stored events."
              icon={<BarChart3 size={24} />}
            />
          </Panel>
          <Panel title="Match rate over time" dense>
            <EmptyState
              title="No match data"
              message="Requires the detection engine and the event query API. Charts on this page render only from real engine output — never simulated."
            />
          </Panel>
          <Panel title="Top triggering rules" dense>
            <EmptyState title="No triggers" message="No rule has ever been evaluated against stored events." />
          </Panel>
          <Panel title="Noisiest channels / hosts" dense>
            <EmptyState
              title="No channel statistics"
              message="Channel and host volume analytics require the event query API, which the backend does not expose yet."
            />
          </Panel>
        </div>
      </PageBody>
    </>
  )
}
