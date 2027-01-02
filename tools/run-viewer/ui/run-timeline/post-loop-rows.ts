/** Pure model of the post-loop review's rows: its five steps, one row per lead, and each close of a resumed run apart. */
import type { RunTimeline } from '../../../../src/actions/run-timeline.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { plural } from '../../../../src/components/run/format.ts'
import { SOME_STEPS_FAILED } from './failed-turn-reasons.ts'
import type { RowStatus, RowTime, TimelineRow } from './model.ts'
import { THINNEST, tookIn, turnRows, type ReviewStep } from './review-turn-rows.ts'
import { skipSentence } from './skip-reasons.ts'

type PostLoopPhase = Extract<RunTimeline['phases'][number], { kind: 'post_loop' }>
type Close = PostLoopPhase['closes'][number]
type Pass = PostLoopPhase['passes'][number]
type PassStep = Pass['disconnect'][number]
type Lead = Pass['leads'][number]
type WaitStep = Extract<ReviewStep, { kind: 'waiting' }>
type WorkStep = Exclude<ReviewStep, WaitStep>
export type LeadResult = Lead['result']
type SpanState = PostLoopPhase['state']
type AtomRow = PostLoopPhase['steps'][number]['steps'][number] | PostLoopPhase['results']['steps'][number]

const OK: RowStatus = { tone: 'ok', label: 'ok' }
const FAILED: RowStatus = { tone: 'failed', label: 'failed' }
const NOT_RUN: RowStatus = { tone: 'none', label: 'not run' }
const NOT_REACHED: RowStatus = { tone: 'none', label: 'not reached' }
const NOT_RECORDED: RowStatus = { tone: 'none', label: 'not recorded for this run' }
const RUNNING: RowStatus = { tone: 'running', label: 'running' }
const PARTLY: RowStatus = { tone: 'partial', label: 'partly recorded' }

/** Kovo's own word for a reason, as words. */
export const words = (token: string): string => token.replaceAll('_', ' ')

/** A verdict in one line, as `submit_verdict` states it. Runs recorded before that hold one flat `confidence` instead. */
export function statedVerdictText(
  stated:
    | { readonly verdict: 'violation'; readonly violationConfidence: string }
    | { readonly verdict: 'intentionally_open' | 'inconclusive' }
    | { readonly confidence: string },
): string {
  if ('confidence' in stated) return `confidence: ${stated.confidence}`
  return stated.verdict === 'violation'
    ? `violation, confidence: ${stated.violationConfidence}`
    : words(stated.verdict)
}

export function leadStatus({ kind }: LeadResult): RowStatus {
  switch (kind) {
    case 'flaw_seen_live':
    case 'flaw_source_only':
    case 'no_violation':
    case 'not_enough_evidence':
    case 'verdict_dropped':
      return OK
    case 'skipped':
    case 'merged':
      return NOT_RUN
    case 'failed_unusable_reply':
    case 'failed_budget':
    case 'failed_model':
    case 'failed_request_size':
    case 'failed_host':
    case 'failed_timeout':
    case 'interrupted':
      return FAILED
    case 'did_not_finish':
      return { tone: 'failed', label: 'did not finish' }
    case 'not_reached':
      return NOT_REACHED
    case 'running':
      return RUNNING
    default:
      return assertNever(kind)
  }
}

/** What came of a review. `leadName` names the lead another one was merged into. */
export function leadResult(result: LeadResult, leadName: (leadId: string) => string): string | null {
  switch (result.kind) {
    case 'flaw_seen_live':
      return 'flaw, seen live'
    case 'flaw_source_only':
      return 'flaw, source only'
    case 'no_violation':
      return 'no violation'
    case 'not_enough_evidence':
      return 'not enough evidence'
    case 'verdict_dropped':
      return `verdict dropped: ${words(result.reason)}`
    case 'skipped':
      return skipSentence(result.reason) ?? result.reason
    case 'merged':
      return `skipped: same question as ${leadName(result.into)}`
    case 'failed_unusable_reply':
      return 'unusable reply'
    case 'failed_budget':
      return 'budget spent'
    case 'failed_model':
      return 'model error'
    case 'failed_request_size':
      return 'request over size limit'
    case 'failed_host':
      return 'host error'
    case 'failed_timeout':
      return 'time ran out'
    case 'interrupted':
      return 'run stopped'
    case 'did_not_finish':
    case 'not_reached':
    case 'running':
      return null
    default:
      return assertNever(result)
  }
}

/** The steps of the review `reviewId` names; none for the chat of a loop agent, or of a review of an older run. */
export const reviewStepsOf = (
  phases: RunTimeline['phases'],
  reviewId: string,
): readonly ReviewStep[] =>
  phases.flatMap(phase =>
    phase.kind === 'post_loop'
      ? phase.passes.flatMap(({ reviewSteps }) => reviewSteps[reviewId] ?? [])
      : [],
  )

const leadName = ({ operation }: Lead): string => operation ?? 'a lead that names no operation'

export const reviewTitleOf = ({ passes }: PostLoopPhase, reviewId: string): string | undefined => {
  const lead = passes.flatMap(({ leads }) => leads).find(row => row.reviewId === reviewId)
  return lead && `review: ${leadName(lead)}`
}

const timeOf = (startedAt: number | null, durationMs: number | null, running = false): RowTime =>
  startedAt === null
    ? { kind: 'none' }
    : {
        ...{ kind: 'recorded', startedAt },
        end: running
          ? { kind: 'running' }
          : durationMs === null
            ? { kind: 'unknown', lastSeenAt: startedAt }
            : { kind: 'at', at: startedAt + durationMs },
      }

const spanTime = (state: SpanState): RowTime =>
  state.kind === 'recorded'
    ? timeOf(state.startedAt, state.endedAt - state.startedAt, state.outcome === 'running')
    : { kind: 'none' }

/** From the first start to the last end of what is under a step. */
function timeOver(times: readonly RowTime[]): RowTime {
  const recorded = times.flatMap(time => (time.kind === 'recorded' ? [time] : []))
  if (!recorded.length) return { kind: 'none' }
  const startedAt = Math.min(...recorded.map(time => time.startedAt))
  if (recorded.some(({ end }) => end.kind === 'running'))
    return { kind: 'recorded', startedAt, end: { kind: 'running' } }
  const last = Math.max(
    ...recorded.map(({ end, startedAt: from }) =>
      end.kind === 'at' ? end.at : end.kind === 'unknown' ? end.lastSeenAt : from,
    ),
  )
  const isOpen = recorded.some(({ end }) => end.kind === 'unknown')
  return {
    ...{ kind: 'recorded', startedAt },
    end: isOpen ? { kind: 'unknown', lastSeenAt: last } : { kind: 'at', at: last },
  }
}

function spanStatus(state: SpanState): RowStatus {
  if (state.kind !== 'recorded') return NOT_RECORDED
  switch (state.outcome) {
    case 'running':
      return RUNNING
    case 'succeeded':
      return OK
    case 'failed':
      return SOME_STEPS_FAILED
    case 'partially_recorded':
      return PARTLY
    default:
      return assertNever(state.outcome)
  }
}

interface Child extends Pick<TimelineRow, 'id' | 'name' | 'status' | 'result' | 'time' | 'action'> {
  /** The sub-steps of a lead's review, and what the turns of one of them did. */
  readonly children: readonly Child[]
}

/** One of the five steps with what it opens to. */
interface Group extends Pick<TimelineRow, 'name' | 'status' | 'result' | 'time'> {
  readonly key: string
  readonly children: readonly Child[]
}

const openStep = (stepId: string | null): TimelineRow['action'] =>
  stepId === null ? { kind: 'none' } : { kind: 'open_step', stepId }

const atomChild = ({ stepId, name, startedAt, state }: AtomRow): Child => ({
  ...{ id: stepId, name, time: timeOf(startedAt, state.durationMs), action: openStep(stepId) },
  status: state.kind === 'succeeded' ? OK : state.kind === 'failed' ? FAILED : NOT_RUN,
  result: state.kind === 'not_run' ? state.why : null,
  children: [],
})

function passStatus({ state }: Pick<PassStep, 'state'>): RowStatus {
  switch (state.kind) {
    case 'succeeded':
      return OK
    case 'failed':
      return FAILED
    case 'not_run':
      return NOT_RUN
    case 'not_reached':
      return NOT_REACHED
    case 'running':
      return RUNNING
    default:
      return assertNever(state)
  }
}

/** `unreached`: what a step without a record says of itself. */
const passChild =
  (attemptId: string, unreached: RowStatus) =>
  (step: PassStep): Child => ({
    ...{ id: step.stepId ?? `${attemptId}.${step.key}`, name: step.name },
    status: step.state.kind === 'not_reached' ? unreached : passStatus(step),
    result: 'why' in step.state ? step.state.why : null,
    time: timeOf(step.startedAt, step.durationMs),
    ...{ action: openStep(step.stepId), children: [] },
  })

/** Over the rows of "Disconnect from the target" or "Prepare the review". */
function stepsStatus(steps: readonly PassStep[], live: boolean): RowStatus {
  const has = (kind: PassStep['state']['kind']) => steps.some(({ state }) => state.kind === kind)
  if (has('failed')) return SOME_STEPS_FAILED
  if (!has('not_reached')) return OK
  if (steps.every(({ state }) => state.kind === 'not_reached')) return NOT_REACHED
  return live ? RUNNING : PARTLY
}

const FLAWS: ReadonlySet<LeadResult['kind']> = new Set(['flaw_seen_live', 'flaw_source_only'])
const flawsIn = (leads: readonly Lead[]): number =>
  leads.filter(({ result }) => FLAWS.has(result.kind)).length

/** A reviewed flaw is advice, so every total says so. */
function reviewResult({ skipped, leads }: Pass): string | null {
  if (skipped) return `skipped: ${words(skipped.reason)}`
  if (!leads.length) return null
  const countOf = (label: string, test: (lead: Lead) => boolean): string[] => {
    const count = leads.filter(test).length
    return count ? [`${count} ${label}`] : []
  }
  const flaws = flawsIn(leads)
  return (
    [
      ...(flaws ? [plural(flaws, 'advisory flaw')] : []),
      ...countOf('cleared', ({ result }) => result.kind === 'no_violation'),
      ...countOf('undecided', ({ result }) => result.kind === 'not_enough_evidence'),
      ...countOf('dropped', ({ result }) => result.kind === 'verdict_dropped'),
      ...countOf('failed', ({ result }) => leadStatus(result).tone === 'failed'),
      ...countOf('skipped', ({ result }) => leadStatus(result) === NOT_RUN),
    ].join(', ') || null
  )
}

const WORK_NAMES: Record<WorkStep['kind'], string> = {
  first_review: 'First review',
  second_review: 'Second review',
  fact_check: 'Fact check',
}
const VERDICTS: Record<NonNullable<WorkStep['verdict']>, string> = {
  violation: 'violation',
  no_violation: 'no violation',
  not_enough_evidence: 'not enough evidence',
  other: 'another verdict',
}
const WAIT_NAMES: Record<WaitStep['until'], string> = {
  loop_end: 'Waiting for the loop to end',
  second_review: 'Waiting for the second review',
  final_result: 'Waiting for the final result',
  unclear: 'Waiting',
}
const WORK_STATUS: Record<WorkStep['state'], RowStatus> = {
  finished: OK,
  failed: FAILED,
  did_not_finish: { tone: 'failed', label: 'did not finish' },
  running: RUNNING,
}
const WAITING: RowStatus = { tone: 'waiting', label: '' }

const TURN_STATUS = { ok: OK, failed: FAILED, running: RUNNING, waiting: WAITING }

/** The rows under a review. Its own time counts every wait, also one without a row. */
function stepRows(reviewId: string, steps: readonly ReviewStep[], time: RowTime): Child[] {
  const totalMs =
    time.kind === 'recorded' && time.end.kind === 'at' ? time.end.at - time.startedAt : 0
  const seen = new Map<ReviewStep['kind'], number>()
  return steps.flatMap((step): Child[] => {
    const { kind, startedAt, end } = step
    const place = (seen.get(kind) ?? 0) + 1
    seen.set(kind, place)
    const own = {
      ...{ id: `${reviewId}.${kind}-${place}`, result: null },
      time: { kind: 'recorded', startedAt, end },
    } as const
    if (step.kind !== 'waiting')
      return [
        {
          ...{ ...own, name: WORK_NAMES[step.kind], status: WORK_STATUS[step.state] },
          result: step.verdict && VERDICTS[step.verdict],
          action: { kind: 'open_chat_part', agentId: reviewId, place: step.place },
          children: turnRows(own.id, reviewId, step.pieces, TURN_STATUS).map(row => ({
            ...{ ...row, children: [] },
          })),
        },
      ]
    if (end.kind === 'at' && end.at - startedAt < totalMs * THINNEST) return []
    const name = WAIT_NAMES[step.until]
    return [{ ...own, name, status: WAITING, action: { kind: 'none' }, children: [] }]
  })
}

/** A review's time with its waits. A review that never ended was last seen at the end of its last sub-step. */
function splitTime(time: RowTime, steps: readonly ReviewStep[]): RowTime {
  if (time.kind === 'none' || !steps.length) return time
  const { startedAt, end } = time
  const lastSeenAt = Math.max(
    ...steps.map(step =>
      step.end.kind === 'at'
        ? step.end.at
        : step.end.kind === 'unknown'
          ? step.end.lastSeenAt
          : step.startedAt,
    ),
  )
  return {
    ...{ kind: 'recorded', startedAt: Math.round(startedAt) },
    // The sub-steps are in whole milliseconds, and add up to the review's own time.
    end:
      end.kind === 'at'
        ? { kind: 'at', at: Math.round(end.at) }
        : end.kind === 'unknown'
          ? { kind: 'unknown', lastSeenAt }
          : end,
    waits: steps.filter(step => step.kind === 'waiting'),
    readingCodeMs: tookIn(steps, 'reading_code'),
  }
}

function leadChildren({ attemptId, leads, reviewSteps }: Pass): Child[] {
  const names = new Map(leads.map(lead => [lead.leadId, leadName(lead)]))
  const uses = Map.groupBy(leads, leadName)
  return leads.map((lead, index) => {
    const { reviewId, result, vulnClass, startedAt, durationMs } = lead
    const steps = (reviewId === null ? null : reviewSteps[reviewId]) ?? []
    const time = splitTime(timeOf(startedAt, durationMs, result.kind === 'running'), steps)
    const isShared = uses.get(leadName(lead))!.length > 1 && vulnClass !== null
    return {
      id: reviewId ?? `${attemptId}.lead-${index + 1}`,
      name: isShared ? `${leadName(lead)} (${vulnClass})` : leadName(lead),
      status: leadStatus(result),
      result: leadResult(result, id => names.get(id) ?? 'another lead'),
      time,
      children: reviewId === null ? [] : stepRows(reviewId, steps, time),
      action: reviewId === null ? { kind: 'none' } : { kind: 'open_chat', agentId: reviewId },
    }
  })
}

function passGroups(pass: Pass | undefined, { attemptId, live }: Close): Group[] {
  const heads = [
    { key: 'disconnect', name: 'Disconnect from the target' },
    { key: 'prepare', name: 'Prepare the review' },
    { key: 'review_leads', name: 'Review the leads' },
  ] as const
  // A close with no record of these steps may be older than the records are: it is not said to have stopped short.
  if (!pass)
    return heads.map(head => ({
      ...{ ...head, status: live ? NOT_REACHED : NOT_RECORDED, result: null },
      ...{ time: { kind: 'none' }, children: [] },
    }))
  const { disconnect, skipped, leads, review } = pass
  // The code graph is only built for a reviewer that opens a workspace.
  const isReviewed = review.kind !== 'not_reached' && skipped === null
  const needed = pass.prepare.filter(
    ({ key, state }) => !(isReviewed && key === 'code_graph' && state.kind === 'not_reached'),
  )
  const prepare = pass.prepare.map(step =>
    passChild(attemptId, needed.includes(step) && !skipped ? NOT_REACHED : NOT_RUN)(step),
  )
  const why = skipped && `skipped: ${words(skipped.reason)}`
  const prepared = stepsStatus(needed, live)
  const reviewed = leadChildren(pass)
  const disconnected = disconnect.map(passChild(attemptId, NOT_REACHED))
  return [
    {
      ...{ ...heads[0], status: stepsStatus(disconnect, live), result: null },
      ...{ time: timeOver(disconnected.map(({ time }) => time)), children: disconnected },
    },
    {
      ...heads[1],
      status: skipped && prepared !== SOME_STEPS_FAILED ? NOT_RUN : prepared,
      result: why ?? (leads.length ? plural(leads.length, 'lead') : null),
      ...{ time: timeOver(prepare.map(({ time }) => time)), children: prepare },
    },
    {
      ...{ ...heads[2], status: review.kind === 'failed' ? SOME_STEPS_FAILED : passStatus({ state: review }) },
      ...{ result: reviewResult(pass), children: reviewed },
      time: timeOver(reviewed.map(({ time }) => time)),
    },
  ]
}

function closeGroups(phase: PostLoopPhase, close: Close): Group[] {
  const { attemptId, chosen, results } = close
  const own = <R extends { readonly attemptId: string }>(rows: readonly R[]): R[] =>
    rows.filter(row => row.attemptId === attemptId)
  const pass = phase.passes.find(candidate => candidate.attemptId === attemptId)
  const choosing = phase.steps.map(({ key, name, steps }): Group => ({
    ...{ key, name, status: spanStatus(chosen), result: null, time: spanTime(chosen) },
    children: own(steps).map(atomChild),
  }))
  const isUnreached = results.kind !== 'recorded' && (close.live || pass?.review.kind === 'not_reached')
  return [
    ...choosing,
    ...passGroups(pass, close),
    {
      ...{ key: phase.results.key, name: phase.results.name, result: null, time: spanTime(results) },
      status: isUnreached ? NOT_REACHED : spanStatus(results),
      children: own(phase.results.steps).map(atomChild),
    },
  ]
}

/** A row and, when it is open, those under it. `levels`: its own, then theirs. */
function childRows(
  { children, ...child }: Child,
  parentId: string,
  [level, ...deeper]: readonly [TimelineRow['level'], ...TimelineRow['level'][]],
  open: ReadonlySet<string>,
): TimelineRow[] {
  const row: TimelineRow = { ...child, level, parentId }
  const [next, ...rest] = deeper
  const { action } = child
  if (!children.length || next === undefined) return [row]
  if (action.kind !== 'open_chat' && action.kind !== 'open_chat_part') return [row]
  const expanded = open.has(child.id)
  return [
    { ...row, action: { ...action, expanded } },
    ...(expanded ? children.flatMap(step => childRows(step, child.id, [next, ...rest], open)) : []),
  ]
}

export function postLoopRows(phase: PostLoopPhase, open: ReadonlySet<string>): TimelineRow[] {
  const { key, name, state, closes, passes } = phase
  // Without a single record there is nothing to tell the closes by: the phase opens to what it would have had first.
  const groups = closes.length
    ? closes.flatMap((close, index) =>
        closeGroups(phase, close).map(group => ({
          ...group,
          key: index === 0 ? group.key : `${group.key}~${index + 1}`,
          name: closes.length > 1 ? `${group.name} (pass ${index + 1})` : group.name,
        })),
      )
    : phase.steps.map((step): Group => ({
        ...{ key: step.key, name: step.name, status: spanStatus(step.state), result: null },
        ...{ time: { kind: 'none' }, children: [] },
      }))
  const toggle = (id: string, count: number): TimelineRow['action'] =>
    count ? { kind: 'toggle', expanded: open.has(id) } : { kind: 'none' }
  const flaws = flawsIn(passes.flatMap(({ leads }) => leads))
  const phaseRow: TimelineRow = {
    ...{ id: key, level: 1, parentId: null, name, status: spanStatus(state) },
    result: flaws ? plural(flaws, 'advisory flaw') : null,
    ...{ time: spanTime(state), action: toggle(key, groups.length) },
  }
  if (!open.has(key)) return [phaseRow]
  return [
    phaseRow,
    ...groups.flatMap(({ children, key: id, ...group }): TimelineRow[] => [
      { ...group, id, level: 2, parentId: key, action: toggle(id, children.length) },
      ...(open.has(id)
        ? children.flatMap(child => childRows(child, id, [3, 4, 5], open))
        : []),
    ]),
  ]
}
