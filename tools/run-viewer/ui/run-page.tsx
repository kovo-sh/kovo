/** One run: its timeline with an agent's chat or a step's details beside it, and its working files. */
import { Link } from '@tanstack/react-router'
import { useCallback, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import type { RunTimeline } from '../../../src/actions/run-timeline.ts'
import type { LoopStepPage, TimelineStepPage } from './run-timeline/shown-answers.ts'
import { AgentChat } from './run-timeline/agent-chat.tsx'
import { chatTitleOf, hasRunningRow, parseOpen, serializeOpen } from './run-timeline/model.ts'
import type { ChatPlace } from './run-timeline/model.ts'
import { MissingRecords } from './run-timeline/missing-records.tsx'
import { LiveContent, Notice, TimelineFrame } from './run-timeline/page-frame.tsx'
import { isKeyboardInTable, SidePanel } from './run-timeline/side-panel.tsx'
import { StepDetailView } from './run-timeline/step-detail.tsx'
import { TimelineTable } from './run-timeline/timeline-table.tsx'
import { useLiveJson, useTicker } from './run-timeline/use-live-json.ts'
import { Icon } from '../../../src/components/run/icons.tsx'
import { runBtn, runIconBtn } from '../../../src/components/run/tw.ts'
import { StatePanel } from '../../../src/components/ui/state-panel.tsx'
import type { RunHeader, RunPage as RunAnswer } from '../shared.ts'
import { runTitleOf } from './run-title.ts'
import { say } from './known-vulns-wording.ts'
import { KnownVulnsView } from './known-vulns-view.tsx'
import { FileView, RunFilesView } from './run-files.tsx'
import { useJson } from './use-json.ts'
import { lastSeenSearch } from './use-runs-list.ts'

/**
 * `open`: the open rows. `agent`: whose chat is open. `turn`: the 1-based place of the turn in view in that chat. `part`:
 * the part of a review's chat it was opened at, until the reader scrolls. `step`: the step whose details are open; with an
 * `agent`, over that agent's chat. `view` and `file`: the working files, and the one being read. `flaw`: the open one of the
 * known vulnerabilities.
 */
export interface RunSearch {
  open?: string
  agent?: string
  turn?: number
  part?: string
  step?: string
  view?: 'files' | 'known'
  file?: string
  flaw?: string
}

function hrefOf(path: string, search: RunSearch): string {
  const given = Object.entries(search).filter(([, value]) => value !== undefined)
  const query = new URLSearchParams(given.map(([name, value]) => [name, String(value)]))
  return `${path}${query.size ? `?${query}` : ''}`
}
const stepHrefOf = (runId: string, stepId: string, search: RunSearch): string =>
  hrefOf(`/runs/${runId}`, { ...search, step: stepId })

const PLAIN_LINK = 'flex-none text-fg-subtle hover:text-fg'
/** To the list as it was left. A link and not a step back in history, where the list may be far away or missing. */
const RunsLink = () => (
  <Link to="/" search={lastSeenSearch()} className={PLAIN_LINK}>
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
  const state = useJson<RunAnswer>(`/api/runs/${encodeURIComponent(runId)}`)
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
  /** Changes the URL in place, without a new entry in the browser's history. */
  readonly onSearch: (change: RunSearch) => Promise<void>
}

export function RunPage(props: RunPageProps) {
  const { run, search, onSearch } = props
  // A link to a page this reader does not have opens the timeline.
  const view = search.view === 'known' && !run.hasKnownVulnerabilities ? undefined : search.view
  const { title, permissionLevel } = runTitleOf(run)
  const permission = permissionLevel === null ? null : `Permission level ${permissionLevel}`
  const tab = (label: string, to: RunSearch['view']) =>
    view === to ? (
      <span aria-current="page" className="flex-none font-medium text-fg">
        {label}
      </span>
    ) : (
      <Link
        to="/runs/$runId"
        params={{ runId: run.runId }}
        search={{ ...search, view: to, file: undefined, flaw: undefined }}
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
      runName={title}
      trail={
        <>
          {tab('Timeline', undefined)}
          {tab('Working files', 'files')}
          {run.hasKnownVulnerabilities && tab(say('tab'), 'known')}
          <span className="ml-auto flex-none text-fg-subtle">
            {[run.app, permission, run.status].filter(Boolean).join(' · ')}
          </span>
        </>
      }
    >
      {view === 'known' ? (
        <KnownVulnsView
          runId={run.runId}
          flaw={search.flaw ?? null}
          onOpen={flaw => void onSearch({ flaw })}
        />
      ) : view === 'files' ? (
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
  run,
  timeline,
  search,
  onSearch,
}: RunPageProps & { timeline: RunTimeline }) {
  const { runId, text } = run
  const now = useTicker(hasRunningRow(timeline.phases))
  /** The row the keyboard is on. */
  const [activeId, setActiveId] = useState<string | null>(null)
  const { open: openRows, agent, step } = search
  const hasChat = agent !== undefined && text.kind === 'shown'
  const isPanelOpen = hasChat || step !== undefined
  const chatStepHref = useCallback(
    (stepId: string, turn: number) => stepHrefOf(runId, stepId, { open: openRows, agent, turn }),
    [runId, openRows, agent],
  )
  const openChatStep = useCallback(
    (stepId: string, turn: number) => void onSearch({ step: stepId, turn, part: undefined }),
    [onSearch],
  )
  const chatHref = useCallback(
    (agentId: string) => hrefOf(`/runs/${runId}`, { open: openRows, agent: agentId }),
    [runId, openRows],
  )
  const openChat = useCallback(
    (agentId: string) =>
      void onSearch(
        agentId === agent
          ? { step: undefined }
          : { agent: agentId, turn: undefined, part: undefined, step: undefined },
      ),
    [agent, onSearch],
  )
  /** Counts the parts opened in the chat that was already open: a chat reads its place once, so each needs a new one. */
  const [visit, setVisit] = useState(0)
  const openChatPart = useCallback(
    async (agentId: string, place: ChatPlace) => {
      const { part, turn } = place
      await onSearch({ agent: agentId, turn, part: part ?? undefined, step: undefined })
      if (agentId === agent) setVisit(count => count + 1)
    },
    [agent, onSearch],
  )
  const closePanel = useCallback(
    () => void onSearch({ agent: undefined, turn: undefined, part: undefined, step: undefined }),
    [onSearch],
  )
  const backToChat = useCallback(() => void onSearch({ step: undefined }), [onSearch])
  const showTurn = useCallback((turn: number) => void onSearch({ turn, part: undefined }), [onSearch])
  return (
    <>
      <MissingRecords {...timeline} />
      <div className="flex min-h-0 min-w-0 flex-1">
        <TimelineTable
          timeline={timeline}
          open={parseOpen(openRows)}
          now={now}
          activeId={activeId}
          panelRowId={agent ?? step ?? null}
          panelTurn={search.turn ?? null}
          isStepOpen={step !== undefined}
          isPanelOpen={isPanelOpen}
          onActivate={setActiveId}
          stepHref={stepId => stepHrefOf(runId, stepId, { open: openRows })}
          onOpenChange={next => void onSearch({ open: serializeOpen(next) })}
          onOpenStep={stepId =>
            void onSearch({ step: stepId, agent: undefined, turn: undefined, part: undefined })
          }
          onOpenChat={(agentId, place) =>
            place === null ? openChat(agentId) : void openChatPart(agentId, place)
          }
        />
        {isPanelOpen && (
          <SidePanel onClose={closePanel}>
            {hasChat && (
              <AgentChat
                key={`${agent}#${visit}`}
                runId={runId}
                agentId={agent}
                title={chatTitleOf(timeline.phases, agent)}
                timeline={timeline}
                now={now}
                turn={search.turn ?? null}
                part={search.part ?? null}
                coveredBy={step ?? null}
                stepHref={chatStepHref}
                onOpenStep={openChatStep}
                agentHref={chatHref}
                onOpenAgent={openChat}
                onTurnChange={showTurn}
                onClose={closePanel}
              />
            )}
            {step !== undefined && (
              <StepPanel
                key={step}
                run={run}
                stepId={step}
                onBack={hasChat ? backToChat : null}
                onClose={closePanel}
              />
            )}
          </SidePanel>
        )}
      </div>
    </>
  )
}

/** One step's details, over the chat they were opened from, if any. */
function StepPanel({
  run,
  stepId,
  onBack,
  onClose,
}: {
  run: RunHeader
  stepId: string
  /** Back to the chat under it; null when the step was not opened from a chat. */
  onBack: (() => void) | null
  onClose: () => void
}) {
  const scroller = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!isKeyboardInTable()) scroller.current?.focus({ preventScroll: true })
  }, [])
  return (
    <section
      aria-label="Step details"
      data-testid="step-panel"
      className="absolute inset-0 z-[3] flex flex-col bg-panel"
    >
      <header className="flex h-9 flex-none items-center gap-2 border-b border-line-2 bg-sunk pl-3.5 pr-1.5 text-[12.5px]">
        {onBack && (
          <button type="button" className={runBtn({ size: 'xs' })} onClick={onBack}>
            <span aria-hidden="true">← </span>
            Back to chat
          </button>
        )}
        <span className="min-w-0 flex-1 truncate font-medium text-fg">Step details</span>
        <button
          type="button"
          aria-label="Close step"
          className={runIconBtn({ size: 'sm' })}
          onClick={onClose}
        >
          <Icon name="x" size={13} />
        </button>
      </header>
      <div
        ref={scroller}
        role="region"
        aria-label="Details of the step"
        tabIndex={0}
        className="min-h-0 flex-1 overflow-auto outline-none focus-visible:shadow-[inset_0_0_0_1px_var(--sel-line)]"
      >
        {run.text.kind === 'withheld' ? (
          <Notice>This step’s text is hidden: {run.text.reason}.</Notice>
        ) : (
          <StepContent run={run} stepId={stepId} />
        )}
      </div>
    </section>
  )
}

function StepContent({ run: { runId, cursor }, stepId }: { run: RunHeader; stepId: string }) {
  const path = `/api/runs/${runId}/timeline/${encodeURIComponent(stepId)}`
  const state = useLiveJson<TimelineStepPage | LoopStepPage>(runId, path, cursor)
  const now = useTicker(state.kind === 'ready' && state.data.row.state.kind === 'running')
  return (
    <LiveContent state={state} missing="This run recorded no such step">
      {page => (
        <StepDetailView
          page={page}
          now={now}
          renderFile={file => <FileView runId={runId} path={`scratch/${runId}/${file}`} />}
        />
      )}
    </LiveContent>
  )
}
