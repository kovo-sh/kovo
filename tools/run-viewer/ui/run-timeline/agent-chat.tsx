/** One agent's turns as a chat beside the timeline table: Kovo's messages, the agent's replies, and its tool calls as cards. */
import { memo, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { MouseEvent } from 'react'
import type { RunTimeline } from '../../../../src/actions/run-timeline.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { fmtN, plural } from '../../../../src/components/run/format.ts'
import { Icon } from '../../../../src/components/run/icons.tsx'
import { cn, runBtn, runIconBtn } from '../../../../src/components/run/tw.ts'
import {
  FailureCallout,
  WF_CHIP,
  WF_LOAD,
  WF_NONE,
  WF_SPIN,
} from '../../../../src/components/run/views/workflow-inspector-parts.tsx'
import { CopyPromptButton } from '../copy-prompt-button.tsx'
import type { ChatTurn } from './shown-answers.ts'
import { AgentLifeLine, PageLink, RestartLine, type AgentLinks } from './agent-life-line.tsx'
import { chatRows, turnsToPrefetch, unloadedTurns } from './chat-feed.ts'
import { Folded, Message, SUBTLE, TEXT } from './chat-message.tsx'
import { isBlank, KEEPS_PLACE, LongTextView } from './long-text.tsx'
import {
  atomStatus,
  cardArguments,
  reasonOf,
  relayedCommand,
  resultLabel,
  stepTimeTexts,
  turnBlocks,
  turnTimeTexts,
  turnUsage,
  type ChatBlock,
  type RowStatus,
  type StepResult,
  type ToolCallCard,
} from './model.ts'
import { reviewStepsOf } from './post-loop-rows.ts'
import { failedCommandSubject, modelCallFailedSubject, type StepPlace } from './prompt-subjects.ts'
import {
  ReviewClosing,
  ReviewOpening,
  SecondReviewOpening,
  SentBackCard,
  TurnRowNote,
} from './review-chat.tsx'
import { isKeyboardInTable } from './side-panel.tsx'
import { StatusLabel } from './timeline-table.tsx'
import { useAgentChat } from './use-live-json.ts'

/** Distance from an end, in pixels, that counts as being there. */
const NEAR = 24

interface CardLinks extends AgentLinks {
  /** Whose chat it is. */
  readonly agentId: string
  readonly stepHref: (stepId: string, turn: number) => string
  readonly onOpenStep: (stepId: string, turn: number) => void
}

export function AgentChat({
  runId,
  agentId,
  title,
  timeline,
  now,
  turn,
  part,
  coveredBy,
  stepHref,
  onOpenStep: openStep,
  agentHref,
  onOpenAgent,
  onTurnChange,
  onClose,
}: {
  runId: string
  title: string
  timeline: RunTimeline
  now: number
  /**
   * The turn to open at; null opens at the newest. Read once for that: from then on the chat reports the turn in view, and
   * comes back here with it. That turn is marked if it failed.
   */
  turn: number | null
  /** The part to open at, before the turn; null for none, and passed over when the chat does not show it. Read once. */
  part: string | null
  /** The step shown over the chat, if any. The chat stays as it is under it, for the way back. */
  coveredBy: string | null
  onTurnChange: (turn: number) => void
  onClose: () => void
} & CardLinks) {
  const scroller = useRef<HTMLDivElement>(null)
  const turnNodes = useRef(new Map<number, HTMLElement>())
  /** While a step covers the chat, the card it was opened from: it gets the keyboard back. */
  const returnTo = useRef(coveredBy)
  const opened = useRef(false)
  /** Whether the next change keeps the newest turn in view. */
  const following = useRef(false)
  const jumping = useRef(false)
  /** Where to open, until the reader scrolls: turns that load around it must not push it away. */
  const aiming = useRef(turn === null && part === null ? null : { turn, part })
  /** The turn being read and where it was, so what is added above it does not move it. */
  const anchor = useRef({ position: 0, top: 0 })
  const ownScrollTop = useRef(-1)
  /** The URL still names the part until a turn is reported. */
  const reported = useRef(part === null ? turn : null)
  const reportTimer = useRef<ReturnType<typeof setTimeout>>(undefined)
  const [atNewest, setAtNewest] = useState(true)

  const atBottom = () => {
    const el = scroller.current
    return el !== null && el.scrollHeight - el.clientHeight - el.scrollTop <= NEAR
  }
  /** The turns on screen now, for what runs between two renders. */
  const shownTurns = useRef<readonly ChatTurn[]>([])
  const topOf = (position: number) => turnNodes.current.get(position)?.offsetTop ?? 0
  const aimedPart = () => {
    const name = aiming.current?.part ?? null
    if (name === null) return null
    return scroller.current?.querySelector<HTMLElement>(`[data-part="${CSS.escape(name)}"]`) ?? null
  }
  /** The turn at the top edge. */
  const turnInView = () => {
    const readingAt = (scroller.current?.scrollTop ?? 0) + 1
    const { current: all } = shownTurns
    return all.findLast(({ position }) => topOf(position) <= readingAt) ?? all[0]
  }
  const { state, ask } = useAgentChat({
    ...{ runId, agentId, timeline, firstTurn: turn },
    onBeforeChange: () => {
      following.current =
        returnTo.current === null &&
        (jumping.current || (opened.current && allLoaded.current && atBottom()))
      const inView = turnInView()
      if (inView) anchor.current = { position: inView.position, top: topOf(inView.position) }
    },
  })
  const chat = state.kind === 'ready' ? state.chat : null
  const unloaded = chat ? unloadedTurns(chat) : { earlier: 0, later: 0 }
  const allLoaded = useRef(false)
  const reviewSteps = reviewStepsOf(timeline.phases, agentId)
  const lifeLines = (steps: NonNullable<typeof chat>['opening'], at: number) =>
    steps.map(step => (
      <AgentLifeLine
        key={step.row.stepId}
        agentId={agentId}
        step={step}
        now={now}
        href={stepHref(step.row.stepId, at)}
        onOpen={() => onOpenStep(step.row.stepId, at)}
        agentHref={agentHref}
        onOpenAgent={onOpenAgent}
      />
    ))

  const report = () => {
    const inView = atBottom() ? shownTurns.current.at(-1) : turnInView()
    if (!inView || inView.position === reported.current) return
    reported.current = inView.position
    onTurnChange(inView.position)
  }

  const prefetch = () => {
    const el = scroller.current
    if (!el || state.kind !== 'ready' || state.problem !== null) return // the reader decides when to try again
    for (const which of turnsToPrefetch(state.chat, el)) ask(which)
  }

  useLayoutEffect(() => {
    const el = scroller.current
    if (!el || !chat?.turns.length) return
    allLoaded.current = unloaded.later === 0
    shownTurns.current = chat.turns
    const toBottom = () => void (el.scrollTop = el.scrollHeight)
    if (!opened.current) {
      opened.current = true
      const at = aiming.current?.turn ?? null
      const turnNode = at === null || at === chat.turnCount ? undefined : turnNodes.current.get(at)
      const node = aimedPart() ?? turnNode
      if (node) el.scrollTop = node.offsetTop
      else {
        aiming.current = null
        toBottom()
        report()
      }
    } else if (aiming.current !== null)
      el.scrollTop = aimedPart()?.offsetTop ?? topOf(aiming.current.turn ?? chat.turnCount)
    else if (following.current) {
      toBottom()
      report()
    } else {
      const node = turnNodes.current.get(anchor.current.position)
      if (node) el.scrollTop += node.offsetTop - anchor.current.top
    }
    if (unloaded.later === 0 || (state.kind === 'ready' && state.problem !== null))
      jumping.current = false
    ownScrollTop.current = el.scrollTop
    setAtNewest(unloaded.later === 0 && atBottom())
    prefetch()
  }, [state])

  const onOpenStep = useCallback(
    (stepId: string, at: number) => {
      returnTo.current = stepId
      clearTimeout(reportTimer.current) // the URL keeps the card's turn
      reported.current = at
      openStep(stepId, at)
    },
    [openStep],
  )
  useEffect(() => {
    const el = scroller.current
    if (coveredBy !== null || returnTo.current === null || !el || !chat) return
    const card = el.querySelector(`[data-step="${CSS.escape(returnTo.current)}"]`)
    returnTo.current = null
    if (isKeyboardInTable()) return
    if (!(card instanceof HTMLElement)) return el.focus({ preventScroll: true })
    card.focus({ preventScroll: true })
    const [box, view] = [card.getBoundingClientRect(), el.getBoundingClientRect()]
    if (box.bottom <= view.top || box.top >= view.bottom) card.scrollIntoView({ block: 'center' })
  }, [coveredBy, chat])

  useEffect(() => () => clearTimeout(reportTimer.current), [])

  const onScroll = () => {
    const el = scroller.current
    if (!el || state.kind !== 'ready') return
    setAtNewest(unloaded.later === 0 && atBottom())
    if (Math.abs(el.scrollTop - ownScrollTop.current) < 1) return
    ownScrollTop.current = -1
    aiming.current = null
    clearTimeout(reportTimer.current)
    reportTimer.current = setTimeout(report, 150)
    prefetch()
  }
  const jumpToNewest = () => {
    aiming.current = null
    if (unloaded.later) {
      jumping.current = true
      ask('latest')
    } else if (scroller.current) scroller.current.scrollTop = scroller.current.scrollHeight
  }

  return (
    <section
      aria-label={`${title} chat`}
      data-testid="agent-chat"
      className={cn(
        'relative flex min-h-0 min-w-0 flex-1 flex-col',
        coveredBy !== null && 'invisible', // and not `hidden`, which would lose its scroll position
      )}
    >
      <header className="flex h-9 flex-none items-center gap-2 border-b border-line-2 bg-sunk pl-3.5 pr-1.5 text-[12.5px]">
        <Icon name="chat" size={13} className="flex-none text-fg-subtle" />
        <h2 className="m-0 min-w-0 flex-1 truncate text-[12.5px] font-medium text-fg">{title}</h2>
        <button
          type="button"
          aria-label="Close chat"
          className={runIconBtn({ size: 'sm' })}
          onClick={onClose}
        >
          <Icon name="x" size={13} />
        </button>
      </header>
      {reviewSteps.length > 0 && <TurnRowNote steps={reviewSteps} turn={turn} />}
      {state.kind === 'ready' && state.problem !== null && (
        <p
          role="status"
          className="m-0 flex flex-none items-center gap-2 border-b border-line bg-warn-soft px-3.5 py-1.5 text-[12px] text-warn-text"
        >
          <span className="min-w-0 flex-1">Could not load more turns: {state.problem}</span>
          <button type="button" className={runBtn({ size: 'xs' })} onClick={() => ask('refresh')}>
            Try again
          </button>
        </p>
      )}
      <div
        ref={scroller}
        {...KEEPS_PLACE}
        role="region"
        aria-label={`${title} turns`}
        tabIndex={0}
        data-testid="agent-chat-turns"
        className="relative min-h-0 flex-1 overflow-y-auto overflow-x-hidden px-3.5 pb-4 outline-none [overflow-anchor:none] focus-visible:shadow-[inset_0_0_0_1px_var(--sel-line)]"
        onScroll={onScroll}
      >
        {state.kind === 'loading' && (
          <p className={WF_LOAD}>
            <span className={WF_SPIN} />
            Loading turns…
          </p>
        )}
        {state.kind === 'failed' && (
          <div className="flex flex-col items-start gap-1 py-3.5">
            <FailureCallout text={`Kovo couldn’t load this chat. ${state.message}`} />
            <button type="button" className={runBtn()} onClick={() => ask('refresh')}>
              Try again
            </button>
          </div>
        )}
        <Unloaded which="earlier" count={unloaded.earlier} onLoad={() => ask('earlier')} />
        {chat && !unloaded.earlier && lifeLines(chat.opening, 1)}
        {chat?.review && !unloaded.earlier && (
          <ReviewOpening review={chat.review} turnCount={chat.turnCount} />
        )}
        {chat &&
          chatRows(chat).map(row => {
            if (row.kind === 'second_review')
              return <SecondReviewOpening key="second-review" second={row.second} />
            const { turn: chatTurn } = row
            return (
              <div
                key={chatTurn.position}
                data-turn={chatTurn.position}
                ref={node => {
                  if (node) turnNodes.current.set(chatTurn.position, node)
                  else turnNodes.current.delete(chatTurn.position)
                }}
              >
                <Turn
                  agentId={agentId}
                  turn={chatTurn}
                  // Only a running turn reads the clock, so a tick leaves every other turn alone.
                  now={isRunning(chatTurn) ? now : 0}
                  isMarked={chatTurn.position === turn && hasFailed(chatTurn)}
                  stepHref={stepHref}
                  onOpenStep={onOpenStep}
                  agentHref={agentHref}
                  onOpenAgent={onOpenAgent}
                  speaker={chat.review ? 'Reviewer' : agentId === 'root' ? 'Root' : agentId}
                />
              </div>
            )
          })}
        {chat && !unloaded.later && lifeLines(chat.closing, Math.max(1, chat.turnCount))}
        {chat?.review && !unloaded.later && (
          <ReviewClosing
            review={chat.review}
            stepHref={stepId => stepHref(stepId, Math.max(1, chat.turnCount))}
            onOpenStep={stepId => onOpenStep(stepId, Math.max(1, chat.turnCount))}
            agentHref={agentHref}
            onOpenAgent={onOpenAgent}
          />
        )}
        <Unloaded which="later" count={unloaded.later} onLoad={() => ask('later')} />
      </div>
      {chat && !atNewest && (
        <button
          type="button"
          data-testid="agent-chat-jump"
          className={cn(
            runBtn({ size: 'sm' }),
            'absolute bottom-3 left-1/2 z-[2] -translate-x-1/2 rounded-full bg-panel shadow-[var(--shadow-card)]',
          )}
          onClick={jumpToNewest}
        >
          <Icon name="chevD" size={11} />
          Jump to latest
        </button>
      )}
    </section>
  )
}

function Unloaded({
  which,
  count,
  onLoad,
}: {
  which: 'earlier' | 'later'
  count: number
  onLoad: () => void
}) {
  if (!count) return null
  return (
    <p
      data-testid={`agent-chat-${which}`}
      className={cn(WF_NONE, 'flex flex-wrap items-center justify-center gap-2')}
    >
      {which === 'earlier' ? 'Earlier' : 'Later'} turns not loaded ({fmtN(count)} remaining)
      <button type="button" className={runBtn({ size: 'xs' })} onClick={onLoad}>
        Load {which}
      </button>
    </p>
  )
}

const isRunning = ({ state }: ChatTurn): boolean =>
  state.kind === 'recorded' && state.end.kind === 'running'
const hasFailed = ({ state }: ChatTurn): boolean =>
  state.kind === 'recorded' && state.outcome === 'failed'

/** Around a failed command of the turn that is marked. */
const IN_MARKED_TURN =
  'group-aria-[current=true]/turn:shadow-[0_0_0_2px_var(--danger)]'

function dividerText(turn: ChatTurn, now: number): string {
  const usage = turnUsage(turn.steps)
  return [
    turn.name,
    ...turnTimeTexts(turn, now),
    usage ? plural(usage.tokens, 'token') : '— tokens',
    usage ? `$${usage.costUsd.toFixed(4)}` : '— cost',
  ].join(' -- ')
}

const Turn = memo(function Turn({
  turn,
  now,
  speaker,
  isMarked,
  ...links
}: { turn: ChatTurn; now: number; speaker: string; isMarked: boolean } & CardLinks) {
  return (
    <section
      aria-label={turn.name}
      aria-current={isMarked || undefined}
      className={cn(
        'group/turn flex flex-col gap-2.5 pb-4',
        isMarked && '-mx-2.5 rounded-[7px] bg-warn-soft px-2.5',
      )}
    >
      <h3
        data-testid="turn-divider"
        className={cn(
          'sticky top-0 z-[1] m-0 flex items-center gap-2 bg-panel py-2 text-[11.5px] font-medium tabular-nums',
          'before:h-px before:flex-1 before:bg-line-2 after:h-px after:flex-1 after:bg-line-2',
          hasFailed(turn) ? 'text-danger' : 'text-fg-muted',
        )}
      >
        {isMarked && <Icon name="alert" size={12} className="flex-none" />}
        {dividerText(turn, now)}
      </h3>
      {turnBlocks(turn).map((block, index) => (
        <Block key={index} {...{ block, now, speaker, ...links }} turn={turn.position} />
      ))}
    </section>
  )
})

function Block({
  block,
  turn,
  now,
  speaker,
  ...links
}: { block: ChatBlock; turn: number; now: number; speaker: string } & CardLinks) {
  switch (block.kind) {
    case 'updates_not_recorded':
      return (
        <p data-from="kovo" className={cn(SUBTLE, 'max-w-[88%] self-start px-2.5')}>
          Kovo’s messages: not recorded
        </p>
      )
    case 'updates':
      return (
        <>
          {block.detail.texts.map((text, index) =>
            // The tag Kovo itself puts on its routine per-turn line.
            typeof text === 'string' && text.startsWith('[host progress]') ? (
              <p
                key={index}
                data-from="kovo"
                data-progress=""
                data-raw-text=""
                className={cn(SUBTLE, TEXT, 'max-w-[88%] self-start px-2.5')}
              >
                {text}
              </p>
            ) : (
              <Message key={index} from="kovo" speaker="Kovo">
                <LongTextView text={text} className={cn('m-0', TEXT)} />
              </Message>
            ),
          )}
        </>
      )
    case 'model':
      return <Reply block={block} speaker={speaker} agentId={links.agentId} turn={turn} />
    case 'restart': {
      const { row, detail } = block
      return (
        <RestartLine
          {...{ row, detail, now, turn }}
          agentId={links.agentId}
          href={links.stepHref(row.stepId, turn)}
          onOpen={() => links.onOpenStep(row.stepId, turn)}
        />
      )
    }
    case 'sent_back':
      return <SentBackCard detail={block.detail} />
    case 'tools': {
      const cards = block.calls.map(card => (
        <ToolCard key={card.call.row.stepId} card={card} turn={turn} now={now} {...links} />
      ))
      if (cards.length === 1) return <div className="flex w-[88%] flex-col self-end">{cards}</div>
      return (
        <div
          role="group"
          aria-label={`Ran together (${cards.length} calls)`}
          data-testid="ran-together"
          className="flex w-[88%] flex-col gap-1.5 self-end border-r-2 border-line-2 pr-2"
        >
          <span className="text-[11px] font-medium text-fg-subtle">
            Ran together ({cards.length} calls)
          </span>
          {cards}
        </div>
      )
    }
    default:
      return assertNever(block)
  }
}

function Reply({
  block: { row, detail },
  speaker,
  agentId,
  turn,
}: {
  block: Extract<ChatBlock, { kind: 'model' }>
  speaker: string
} & Pick<StepPlace, 'agentId' | 'turn'>) {
  const { state } = row
  switch (state.kind) {
    case 'running':
      return (
        <Message from="agent" speaker={speaker}>
          <span className="inline-flex items-center gap-2 text-fg-subtle">
            <span className={WF_SPIN} />
            Waiting for the model…
          </span>
        </Message>
      )
    case 'failed':
      return (
        <Message from="agent" speaker={speaker}>
          <span className="font-medium text-danger">The model call failed</span>
          <FailureCallout text={errorText(state.error)} />
          <CopyPromptButton
            about={`the failed model call of turn ${turn}`}
            subject={(page, signal) =>
              modelCallFailedSubject(page, { agentId, turn, stepId: row.stepId }, signal)
            }
          />
        </Message>
      )
    case 'did_not_finish':
    case 'stopped':
      return (
        <Message from="agent" speaker={speaker}>
          <StatusLabel status={atomStatus(row)} />
        </Message>
      )
    case 'succeeded':
    case 'from_transcript': {
      const { saved } = detail
      if (saved.kind !== 'saved')
        return (
          <Message from="agent" speaker={speaker}>
            <p className={SUBTLE}>{saved.reason}</p>
          </Message>
        )
      const { reply, reasoning } = saved.value
      return (
        <Message from="agent" speaker={speaker}>
          {!isBlank(reply) ? (
            <LongTextView text={reply} className={cn('m-0', TEXT)} />
          ) : (
            <p className="m-0 italic text-fg-subtle">(empty reply)</p>
          )}
          {!isBlank(reasoning) && (
            <Folded title="Reasoning" text={reasoning} />
          )}
        </Message>
      )
    }
    default:
      return assertNever(state)
  }
}

const errorText = ({
  code,
  name,
  message,
}: {
  code: string | null
  name: string
  message: string
}) => `${code ?? name}: ${message}`

/** For a call Kovo could not run to an answer. */
const CopyFailedCommand = ({ name, ...place }: { name: string } & StepPlace) => (
  <CopyPromptButton
    about={`${name}, turn ${place.turn}`}
    subject={(page, signal) => failedCommandSubject(page, place, signal)}
  />
)

function ToolCard({
  card: {
    call: { row, detail },
    relayed,
  },
  turn,
  now,
  agentId,
  stepHref,
  onOpenStep,
  agentHref,
  onOpenAgent,
}: {
  card: ToolCallCard
  turn: number
  now: number
} & CardLinks) {
  const status = atomStatus(row)
  const failed = status.tone === 'failed'
  const startedAgent = detail.kind === 'tool_called' ? detail.startedAgent : null
  const preview = previewOf(row.name, detail)
  const reason = reasonOf(row.result)
  const onClick = (event: MouseEvent) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey) return // the browser opens the link in a new tab
    event.preventDefault()
    onOpenStep(row.stepId, turn)
  }
  const card = (
    <a
      href={stepHref(row.stepId, turn)}
      data-step={row.stepId}
      data-failed={failed || undefined}
      onClick={onClick}
      className={cn(
        'flex min-w-0 flex-col gap-1 rounded-[7px] border px-2.5 py-2 text-[12px] leading-[17px] no-underline outline-none',
        'hover:bg-hover focus:shadow-[0_0_0_1px_var(--sel-line)]',
        failed ? 'border-danger bg-danger-soft text-danger' : 'border-line-2 bg-panel text-fg',
        failed && IN_MARKED_TURN,
      )}
    >
      <span className="flex min-w-0 items-center gap-2">
        <span className="min-w-0 truncate font-medium" title={row.name}>
          {row.name}
        </span>
        <span className="flex-none">
          <StatusLabel status={status} />
        </span>
        <ResultChip result={row.result} status={status} />
      </span>
      <span
        data-raw-text=""
        className={cn('line-clamp-2 text-fg-muted', TEXT, preview.isCode && 'font-mono')}
      >
        {preview.text}
      </span>
      {reason !== null && (
        <span data-raw-text="" className={cn('line-clamp-3', TEXT)}>
          {reason}
        </span>
      )}
      {row.state.kind === 'failed' && (
        <span data-raw-text="" className={TEXT}>
          {errorText(row.state.error)}
        </span>
      )}
      <span className="tabular-nums text-fg-subtle">{stepTimeTexts(row, now).join(' · ')}</span>
    </a>
  )
  const hasError = row.state.kind === 'failed'
  if (!startedAgent && !relayed.length && !hasError) return card
  return (
    <div className="flex min-w-0 flex-col gap-1">
      {card}
      {hasError && (
        <span className="flex justify-end empty:hidden">
          <CopyFailedCommand name={row.name} {...{ agentId, turn }} stepId={row.stepId} />
        </span>
      )}
      {relayed.length > 0 && (
        <ul
          aria-label="Kovo tools this command called"
          className="m-0 ml-2.5 flex list-none flex-col gap-1 border-l border-line-2 p-0 pl-2"
        >
          {relayed.map(call => (
            <li key={call.row.stepId}>
              <RelayedLine
                call={call}
                now={now}
                {...{ agentId, turn }}
                href={stepHref(call.row.stepId, turn)}
                onOpen={() => onOpenStep(call.row.stepId, turn)}
              />
            </li>
          ))}
        </ul>
      )}
      {startedAgent && (
        <span className="min-w-0 pl-2.5 text-[12px] leading-[17px] text-fg-muted [overflow-wrap:anywhere]">
          Started{' '}
          <PageLink href={agentHref(startedAgent.id)} onOpen={() => onOpenAgent(startedAgent.id)}>
            {startedAgent.name}
          </PageLink>
        </span>
      )}
    </div>
  )
}

function previewOf(name: string, detail: ToolCallCard['call']['detail']) {
  if (detail.kind === 'relayed_tool_called')
    return { text: relayedCommand(name, detail.argv), isCode: true }
  const { saved } = detail
  return saved.kind === 'saved'
    ? { text: cardArguments(saved.value.arguments), isCode: true }
    : { text: saved.reason, isCode: false }
}

/** What came of a call, unless its status already says it (`exit 1`). */
function ResultChip({ result, status }: { result: StepResult | null; status: RowStatus }) {
  if (!result) return null
  const label = resultLabel(result)
  if (label === status.label) return null
  return (
    <span className={cn(WF_CHIP, 'ml-auto min-w-0')} title={`Result: ${label}`}>
      <span className="truncate">{label}</span>
    </span>
  )
}

/** A Kovo tool a shell command called, under that command's card. */
function RelayedLine({
  call: { row },
  now,
  href,
  onOpen,
  agentId,
  turn,
}: {
  call: ToolCallCard['relayed'][number]
  now: number
  href: string
  onOpen: () => void
} & Pick<StepPlace, 'agentId' | 'turn'>) {
  const status = atomStatus(row)
  return (
    <span
      data-relayed=""
      data-failed={status.tone === 'failed' || undefined}
      className={cn(
        'flex min-w-0 flex-wrap items-center gap-x-2 text-[12px] leading-[17px] text-fg-muted',
        status.tone === 'failed' && cn('rounded-[3px]', IN_MARKED_TURN),
      )}
    >
      <PageLink href={href} onOpen={onOpen} stepId={row.stepId}>
        {row.name}
      </PageLink>
      <StatusLabel status={status} />
      <span className="tabular-nums text-fg-subtle">{stepTimeTexts(row, now).join(' · ')}</span>
      <ResultChip result={row.result} status={status} />
      {row.state.kind === 'failed' && (
        <CopyFailedCommand name={row.name} {...{ agentId, turn }} stepId={row.stepId} />
      )}
    </span>
  )
}
