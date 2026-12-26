import { createFileRoute, getRouteApi, Link } from '@tanstack/react-router'
import {
  LiveContent,
  TimelineFrame,
} from '../../../../../tools/run-viewer/ui/run-timeline/page-frame.tsx'
import { StepDetailView } from '../../../../../tools/run-viewer/ui/run-timeline/step-detail.tsx'
import {
  useLiveJson,
  useTicker,
} from '../../../../../tools/run-viewer/ui/run-timeline/use-live-json.ts'
import { runLabel } from '../../../../components/run/format.ts'
import { FilePreview } from '../../../../components/run/views/run-files-viewer.tsx'
import type { LoopStepPage, TimelineStepPage } from '../../../../actions/run-timeline.ts'

export const Route = createFileRoute('/runs/$runId/timeline/$stepId')({ component: StepRoute })

const runRoute = getRouteApi('/runs/$runId')

function StepRoute() {
  const { run, cursor } = runRoute.useLoaderData()
  const { stepId } = Route.useParams()
  const search = Route.useSearch()
  const path = `/api/runs/${run.id}/timeline/${encodeURIComponent(stepId)}`
  const state = useLiveJson<TimelineStepPage | LoopStepPage>(run.id, path, cursor)
  const now = useTicker(state.kind === 'ready' && state.data.row.state.kind === 'running')
  return (
    <TimelineFrame
      back={null}
      runId={run.id}
      runName={runLabel(run.goal, run.label)}
      trail={
        <>
          <Link
            to="/runs/$runId/timeline"
            params={{ runId: run.id }}
            search={search}
            className="flex-none text-fg-subtle hover:text-fg"
          >
            Timeline
          </Link>
          <span className="flex-none text-fg-faint">/</span>
          <span className="min-w-0 truncate font-medium text-fg">
            {state.kind === 'ready' ? state.data.row.name : 'Step'}
          </span>
        </>
      }
    >
      <LiveContent state={state} missing="This run recorded no such step">
        {page => (
          <div className="min-h-0 flex-1 overflow-auto">
            <StepDetailView
              page={page}
              now={now}
              renderFile={file => (
                <FilePreview runId={run.id} projectId={run.projectId} root="scratch" path={file} />
              )}
            />
          </div>
        )}
      </LiveContent>
    </TimelineFrame>
  )
}
