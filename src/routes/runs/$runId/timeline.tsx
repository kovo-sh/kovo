import { createFileRoute, getRouteApi, Outlet, useChildMatches } from '@tanstack/react-router'
import { useState } from 'react'
import { LiveContent, Notice, TimelineFrame } from '../../../components/run-timeline/page-frame.tsx'
import { hasRunningRow, parseOpen, serializeOpen } from '../../../components/run-timeline/model.ts'
import { TimelineTable } from '../../../components/run-timeline/timeline-table.tsx'
import {
  useLiveJson,
  useLoopRows,
  useTicker,
} from '../../../components/run-timeline/use-live-json.ts'
import { plural, runLabel } from '../../../components/run/format.ts'
import type { RunTimeline } from '../../../actions/run-timeline.ts'
import { NotFoundView } from '../../__root.tsx'

type TimelineSearch = { open?: string }

/** Team-only. The step page is a child route, so it keeps `open` in its URL and Back restores the same rows. */
export const Route = createFileRoute('/runs/$runId/timeline')({
  validateSearch: (search: Record<string, unknown>): TimelineSearch =>
    typeof search.open === 'string' ? { open: search.open } : {},
  component: TimelineRoute,
})

const runRoute = getRouteApi('/runs/$runId')

function TimelineRoute() {
  const { runTimelineEnabled } = runRoute.useLoaderData()
  const showsStep = useChildMatches().length > 0
  const [activeId, setActiveId] = useState<string | null>(null)
  if (!runTimelineEnabled) return <NotFoundView />
  return showsStep ? <Outlet /> : <TimelinePage activeId={activeId} onActivate={setActiveId} />
}

function TimelinePage(props: { activeId: string | null; onActivate: (id: string) => void }) {
  const { run, cursor } = runRoute.useLoaderData()
  const state = useLiveJson<RunTimeline>(run.id, `/api/runs/${run.id}/timeline`, cursor)
  return (
    <TimelineFrame
      runId={run.id}
      runName={runLabel(run.goal, run.label)}
      trail={<span className="font-medium text-fg">Timeline</span>}
    >
      <LiveContent state={state} missing="Timeline not found">
        {timeline => <LoadedTimeline runId={run.id} timeline={timeline} {...props} />}
      </LiveContent>
    </TimelineFrame>
  )
}

function LoadedTimeline({
  runId,
  timeline,
  activeId,
  onActivate,
}: {
  runId: string
  timeline: RunTimeline
  activeId: string | null
  onActivate: (id: string) => void
}) {
  const search = Route.useSearch()
  const navigate = Route.useNavigate()
  const now = useTicker(hasRunningRow(timeline.phases))
  const open = parseOpen(search.open)
  const loopRows = useLoopRows(runId, timeline, open)
  const missing = timeline.lostWrites + timeline.unreadableRecords
  return (
    <>
      {missing > 0 && (
        <Notice>
          {plural(missing, 'timeline record')} could not be saved or read, so rows may be missing.
        </Notice>
      )}
      <TimelineTable
        timeline={timeline}
        loopRows={loopRows}
        open={open}
        now={now}
        activeId={activeId}
        onActivate={onActivate}
        stepHref={stepId => {
          const query =
            search.open === undefined ? '' : `?${new URLSearchParams({ open: search.open })}`
          return `/runs/${runId}/timeline/${stepId}${query}`
        }}
        onOpenChange={next =>
          void navigate({
            search: { open: serializeOpen(next) },
            replace: true,
            resetScroll: false,
          })
        }
        onOpenStep={stepId =>
          void navigate({ to: '/runs/$runId/timeline/$stepId', params: { runId, stepId }, search })
        }
      />
    </>
  )
}
