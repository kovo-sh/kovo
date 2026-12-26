import { createFileRoute, getRouteApi, Outlet, useChildMatches } from '@tanstack/react-router'
import { useCallback, useState } from 'react'
import { AgentChat } from '../../../../tools/run-viewer/ui/run-timeline/agent-chat.tsx'
import {
  LiveContent,
  Notice,
  TimelineFrame,
} from '../../../../tools/run-viewer/ui/run-timeline/page-frame.tsx'
import {
  hasRunningRow,
  parseOpen,
  serializeOpen,
} from '../../../../tools/run-viewer/ui/run-timeline/model.ts'
import { TimelineTable } from '../../../../tools/run-viewer/ui/run-timeline/timeline-table.tsx'
import {
  useLiveJson,
  useTicker,
} from '../../../../tools/run-viewer/ui/run-timeline/use-live-json.ts'
import { plural, runLabel } from '../../../components/run/format.ts'
import type { RunTimeline } from '../../../actions/run-timeline.ts'
import { NotFoundView } from '../../__root.tsx'

/** `open`: the open rows. `agent`: whose chat is open. `turn`: the 1-based place of the turn in view in that chat. */
type TimelineSearch = { open?: string; agent?: string; turn?: number }

/** Team-only. The step page is a child route, so it keeps these in its URL and Back restores the same view. */
export const Route = createFileRoute('/runs/$runId/timeline')({
  validateSearch: ({ open, agent, turn }: Record<string, unknown>): TimelineSearch => ({
    ...(typeof open === 'string' ? { open } : {}),
    ...(typeof agent === 'string' ? { agent } : {}),
    ...(typeof turn === 'number' && Number.isSafeInteger(turn) && turn > 0 ? { turn } : {}),
  }),
  component: TimelineRoute,
})

function hrefOf(runId: string, search: TimelineSearch, stepId?: string): string {
  const given = Object.entries(search).filter(([, value]) => value !== undefined)
  const query = new URLSearchParams(given.map(([name, value]) => [name, String(value)]))
  const step = stepId === undefined ? '' : `/${stepId}`
  return `/runs/${runId}/timeline${step}${query.size ? `?${query}` : ''}`
}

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
  const { open: openRows, agent } = search
  const update = useCallback(
    (change: TimelineSearch) =>
      navigate({
        search: previous => ({ ...previous, ...change }),
        replace: true,
        resetScroll: false,
      }),
    [navigate],
  )
  const openStep = useCallback(
    (stepId: string, change: TimelineSearch) =>
      navigate({
        to: '/runs/$runId/timeline/$stepId',
        params: { runId, stepId },
        search: previous => ({ ...previous, ...change }),
      }),
    [navigate, runId],
  )
  const chatStepHref = useCallback(
    (stepId: string, turn: number) => hrefOf(runId, { open: openRows, agent, turn }, stepId),
    [runId, openRows, agent],
  )
  const openChatStep = useCallback(
    async (stepId: string, turn: number) => {
      onActivate(stepId) // Back puts the keyboard on this card
      await update({ turn })
      await openStep(stepId, { turn })
    },
    [onActivate, update, openStep],
  )
  const chatHref = useCallback(
    (agentId: string) => hrefOf(runId, { open: openRows, agent: agentId }),
    [runId, openRows],
  )
  const openChat = useCallback(
    (agentId: string) => {
      if (agentId !== agent) void update({ agent: agentId, turn: undefined })
    },
    [agent, update],
  )
  const closeChat = useCallback(() => void update({ agent: undefined, turn: undefined }), [update])
  const showTurn = useCallback((turn: number) => void update({ turn }), [update])
  const agents = timeline.phases.flatMap(phase => (phase.kind === 'loop' ? phase.agents : []))
  const missing = timeline.lostWrites + timeline.unreadableRecords
  return (
    <>
      {missing > 0 && (
        <Notice>
          {plural(missing, 'timeline record')} could not be saved or read, so rows may be missing.
        </Notice>
      )}
      <div className="flex min-h-0 flex-1">
        <TimelineTable
          timeline={timeline}
          open={open}
          now={now}
          activeId={activeId}
          chatAgentId={agent ?? null}
          onActivate={onActivate}
          stepHref={stepId => hrefOf(runId, search, stepId)}
          onOpenChange={next => void update({ open: serializeOpen(next) })}
          onOpenStep={stepId => void openStep(stepId, {})}
          onOpenChat={openChat}
        />
        {agent !== undefined && (
          <AgentChat
            key={agent}
            runId={runId}
            agentId={agent}
            title={agents.find(({ id }) => id === agent)?.name ?? agent}
            timeline={timeline}
            now={now}
            turn={search.turn ?? null}
            focusStepId={activeId}
            stepHref={chatStepHref}
            onOpenStep={openChatStep}
            agentHref={chatHref}
            onOpenAgent={openChat}
            onTurnChange={showTurn}
            onClose={closeChat}
          />
        )}
      </div>
    </>
  )
}
