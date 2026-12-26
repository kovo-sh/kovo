/** One run: its timeline with an agent's chat beside it, its working files, and the page of one step. */
import { Link } from '@tanstack/react-router'
import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import type {
  LoopStepPage,
  RunTimeline,
  TimelineStepPage,
} from '../../../src/actions/run-timeline.ts'
import { AgentChat } from './run-timeline/agent-chat.tsx'
import {
  chatTitleOf,
  hasRunningRow,
  parseOpen,
  serializeOpen,
} from './run-timeline/model.ts'
import {
  LiveContent,
  Notice,
  TimelineFrame,
} from './run-timeline/page-frame.tsx'
import { StepDetailView } from './run-timeline/step-detail.tsx'
import { TimelineTable } from './run-timeline/timeline-table.tsx'
import { useLiveJson, useTicker } from './run-timeline/use-live-json.ts'
import { plural, runLabel } from '../../../src/components/run/format.ts'
import { StatePanel } from '../../../src/components/ui/state-panel.tsx'
import type { RunHeader, RunPage as RunAnswer } from '../shared.ts'
import { FileView, RunFilesView } from './run-files.tsx'
import { lastSeenFilters } from './runs-page.tsx'
import { useJson } from './use-json.ts'

/**
 * `open`: the open rows. `agent`: whose chat is open. `turn`: the 1-based place of the turn in view in that chat. `view`
 * and `file`: the working files, and the one being read.
 */
export interface RunSearch {
  open?: string
  agent?: string
  turn?: number
  view?: 'files'
  file?: string
}

function hrefOf(path: string, search: RunSearch): string {
  const given = Object.entries(search).filter(([, value]) => value !== undefined)
  const query = new URLSearchParams(given.map(([name, value]) => [name, String(value)]))
  return `${path}${query.size ? `?${query}` : ''}`
}
const stepHrefOf = (runId: string, stepId: string, search: RunSearch): string =>
  hrefOf(`/runs/${runId}/steps/${encodeURIComponent(stepId)}`, search)

const Slash = () => <span className="flex-none text-fg-faint">/</span>
const PLAIN_LINK = 'flex-none text-fg-subtle hover:text-fg'
/** To the list as it was left. A link and not a step back in history, where the list may be far away or missing. */
const RunsLink = () => (
  <Link to="/" search={lastSeenFilters()} className={PLAIN_LINK}>
    <span aria-hidden="true">← </span>
    All runs
  </Link>
)

/** Loads what every page of a run needs; a run that cannot be opened says why. */
export function WithRun({
  runId,
  children,
}: {
  runId: string
  children: (run: RunHeader) => ReactNode
}) {
  const state = useJson<RunAnswer>(`/api/runs/${encodeURIComponent(runId)}`, null)
  if (state.kind === 'ready' && state.data.kind === 'open') return children(state.data)
  if (state.kind === 'loading')
    return <p className="m-0 px-[18px] py-4 text-[12.5px] text-fg-subtle">Loading…</p>
  const reason =
    state.kind === 'failed'
      ? state.message
      : state.data.kind === 'unavailable'
        ? state.data.reason
        : undefined
  return (
    <main className="flex h-screen items-center justify-center bg-panel p-6 text-fg">
      <StatePanel
        kind="not-found"
        variant="page"
        title="This run cannot be opened"
        description={reason}
        action={<RunsLink />}
      />
    </main>
  )
}

interface RunPageProps {
  readonly run: RunHeader
  readonly search: RunSearch
  /** The row to put the keyboard on, kept while a step page is open. */
  readonly activeId: string | null
  readonly onActivate: (id: string) => void
  readonly onSearch: (change: RunSearch) => Promise<void>
  readonly onOpenStep: (stepId: string, change: RunSearch) => Promise<void>
}

export function RunPage(props: RunPageProps) {
  const { run, search, onSearch } = props
  const showsFiles = search.view === 'files'
  const tab = (label: string, isOpen: boolean, view: 'files' | undefined) =>
    isOpen ? (
      <span aria-current="page" className="flex-none font-medium text-fg">
        {label}
      </span>
    ) : (
      <Link
        to="/runs/$runId"
        params={{ runId: run.runId }}
        search={{ ...search, view, file: undefined }}
        // Both tabs share a path, so the router must tell them apart by `view`.
        activeOptions={{ exact: true, includeSearch: true, explicitUndefined: true }}
        className={PLAIN_LINK}
      >
        {label}
      </Link>
    )
  return (
    <TimelineFrame
      back={<RunsLink />}
      runId={run.runId}
      runName={runLabel(run.name)}
      trail={
        <>
          {tab('Timeline', !showsFiles, undefined)}
          {tab('Working files', showsFiles, 'files')}
          <span className="ml-auto flex-none text-fg-subtle">
            {[run.app, run.status].filter(Boolean).join(' · ')}
          </span>
        </>
      }
    >
      {showsFiles ? (
        <RunFilesView
          runId={run.runId}
          file={search.file ?? null}
          onOpen={file => void onSearch({ file })}
        />
      ) : (
        <TimelineView {...props} />
      )}
    </TimelineFrame>
  )
}

function TimelineView(props: RunPageProps) {
  const { runId, cursor, text } = props.run
  const state = useLiveJson<RunTimeline>(runId, `/api/runs/${runId}/timeline`, cursor)
  return (
    <>
      {text.kind === 'withheld' && <Notice>Chat text is hidden: {text.reason}.</Notice>}
      <LiveContent state={state} missing="Timeline not found">
        {timeline => <LoadedTimeline {...props} timeline={timeline} />}
      </LiveContent>
    </>
  )
}

function LoadedTimeline({
  run: { runId, text },
  timeline,
  search,
  activeId,
  onActivate,
  onSearch,
  onOpenStep,
}: RunPageProps & { timeline: RunTimeline }) {
  const now = useTicker(hasRunningRow(timeline.phases))
  const { open: openRows, agent } = search
  const chatStepHref = useCallback(
    (stepId: string, turn: number) => stepHrefOf(runId, stepId, { open: openRows, agent, turn }),
    [runId, openRows, agent],
  )
  const openChatStep = useCallback(
    async (stepId: string, turn: number) => {
      onActivate(stepId) // Back puts the keyboard on this card
      await onSearch({ turn })
      await onOpenStep(stepId, { turn })
    },
    [onActivate, onSearch, onOpenStep],
  )
  const chatHref = useCallback(
    (agentId: string) => hrefOf(`/runs/${runId}`, { open: openRows, agent: agentId }),
    [runId, openRows],
  )
  const openChat = useCallback(
    (agentId: string) => {
      if (agentId !== agent) void onSearch({ agent: agentId, turn: undefined })
    },
    [agent, onSearch],
  )
  const closeChat = useCallback(
    () => void onSearch({ agent: undefined, turn: undefined }),
    [onSearch],
  )
  const showTurn = useCallback((turn: number) => void onSearch({ turn }), [onSearch])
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
          open={parseOpen(openRows)}
          now={now}
          activeId={activeId}
          chatAgentId={agent ?? null}
          onActivate={onActivate}
          stepHref={stepId => stepHrefOf(runId, stepId, search)}
          onOpenChange={next => void onSearch({ open: serializeOpen(next) })}
          onOpenStep={stepId => void onOpenStep(stepId, {})}
          onOpenChat={openChat}
        />
        {agent !== undefined && text.kind === 'shown' && (
          <AgentChat
            key={agent}
            runId={runId}
            agentId={agent}
            title={chatTitleOf(timeline.phases, agent)}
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

export function StepPage({
  run,
  stepId,
  search,
}: {
  run: RunHeader
  stepId: string
  search: RunSearch
}) {
  const { runId, text } = run
  const [name, setName] = useState('Step')
  return (
    <TimelineFrame
      back={<RunsLink />}
      runId={runId}
      runName={runLabel(run.name)}
      trail={
        <>
          <Link to="/runs/$runId" params={{ runId }} search={search} className={PLAIN_LINK}>
            Timeline
          </Link>
          <Slash />
          <span className="min-w-0 truncate font-medium text-fg">{name}</span>
        </>
      }
    >
      {text.kind === 'withheld' ? (
        <Notice>This step’s text is hidden: {text.reason}.</Notice>
      ) : (
        <StepContent run={run} stepId={stepId} onName={setName} />
      )}
    </TimelineFrame>
  )
}

function StepContent({
  run: { runId, cursor },
  stepId,
  onName,
}: {
  run: RunHeader
  stepId: string
  onName: (name: string) => void
}) {
  const path = `/api/runs/${runId}/timeline/${encodeURIComponent(stepId)}`
  const state = useLiveJson<TimelineStepPage | LoopStepPage>(runId, path, cursor)
  const now = useTicker(state.kind === 'ready' && state.data.row.state.kind === 'running')
  const name = state.kind === 'ready' ? state.data.row.name : null
  useEffect(() => {
    if (name !== null) onName(name)
  }, [name, onName])
  return (
    <LiveContent state={state} missing="This run recorded no such step">
      {page => (
        <div className="min-h-0 flex-1 overflow-auto">
          <StepDetailView
            page={page}
            now={now}
            renderFile={file => <FileView runId={runId} path={`scratch/${runId}/${file}`} />}
          />
        </div>
      )}
    </LiveContent>
  )
}
