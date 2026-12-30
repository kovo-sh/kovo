/**
 * Run timeline, post-loop review, reading: every close's steps 2 to 4 (`post-loop-review.ts` records them) as rows, one
 * per lead. Pure over the stored records.
 */
import {
  cleanTexts,
  DISCONNECT_STEPS,
  REVIEW_EVENT,
  reviewRecordSchema,
  type BodyOf,
  type Clean,
  type PlannedLead,
  type ReviewBody,
  type ReviewersReady,
  type ReviewResult,
} from './post-loop-review.ts'
import { END_ENDED_EVENT, endEndedSchema } from './loop-end.ts'
import type { ReviewTurnKindOf } from './post-loop-review-pieces.ts'
import { reviewPartsIn, reviewSteps, type ReviewStep } from './post-loop-review-steps.ts'
import type { FactCheck, LeadOrigin, TranscriptRow } from './post-loop-verdict-records.ts'
import { NOT_RECORDED, type NotRecorded, type RunTimelineEvent } from './step-record.ts'

export type StepState =
  | { readonly kind: 'succeeded' }
  | { readonly kind: 'failed'; readonly why: string }
  | { readonly kind: 'not_run'; readonly why: string }
  | { readonly kind: 'running' }
  /** No record: the close was stopped, taken over or cut off before it (or is not there yet). */
  | { readonly kind: 'not_reached' }

type PassBody = BodyOf<
  | 'disconnect_step'
  | 'source_pinned'
  | 'reviewers_ready'
  | 'code_graph'
  | 'leads_planned'
  | 'case_files_written'
>
type PrepareKey = Exclude<PassBody['kind'], 'disconnect_step'>
type PassStepKey = PrepareKey | (typeof DISCONNECT_STEPS)[number]['key']

export interface PassStep {
  readonly key: PassStepKey
  /** Names the step's page (`post-loop-pass-page.ts`); null when it left no record. */
  readonly stepId: string | null
  readonly name: string
  readonly state: StepState
  readonly startedAt: number | null
  readonly durationMs: number | null
}

/** One lead of the plan. No lead is left out: a skipped or merged one is a row with its reason. */
export interface LeadReviewRow extends Omit<PlannedLead, 'decision'> {
  /** Names the page of this review (`buildPostLoopStepPage`); null when no reviewer was asked. */
  readonly reviewId: string | null
  readonly packetSha256: string | null
  readonly result:
    | ReviewResult
    | { readonly kind: 'merged'; readonly into: string }
    | { readonly kind: 'not_reached' | 'running' | 'did_not_finish' }
  /** What a reported flaw rests on. It is advice from a reviewer, never a finding the loop proved. Null: no flaw. */
  readonly advisoryFlaw: 'source_and_live_traffic' | 'source_only' | null
  readonly startedAt: number | null
  readonly durationMs: number | null
  readonly factCheck: FactCheck | null
  /** Where each turn of the reviewer's conversation is saved, oldest first. */
  readonly turns: readonly TranscriptRow[]
  /** For the team only: the reviewer never saw it. */
  readonly teamOnly: { readonly origin: Omit<LeadOrigin, 'leadId'> | NotRecorded }
}

const advisoryFlawOf = (kind: LeadReviewRow['result']['kind']): LeadReviewRow['advisoryFlaw'] =>
  kind === 'flaw_seen_live'
    ? 'source_and_live_traffic'
    : kind === 'flaw_source_only'
      ? 'source_only'
      : null

/** One close and its review. A resumed run closes again, and that pass has its own rows. */
export interface PostLoopPass {
  readonly attemptId: string
  readonly disconnect: readonly PassStep[]
  readonly prepare: readonly PassStep[]
  /** Set when the whole review was skipped. */
  readonly skipped: Pick<BodyOf<'review_skipped'>, 'reason' | 'facts'> | null
  readonly reviewers: ReviewersReady | null
  readonly review: StepState
  readonly leads: readonly LeadReviewRow[]
  /** What each review spent its time on, by `reviewId`; none for a review whose turns were not recorded. */
  readonly reviewSteps: Readonly<Record<string, readonly ReviewStep[]>>
}

const NOT_REACHED = { kind: 'not_reached' } as const
const timesOf = ({ startedAt, durationMs }: { startedAt: number; durationMs: number }) => ({
  ...{ startedAt, durationMs },
})

type Bodies = readonly ReviewBody[]
export const allOf = <K extends ReviewBody['kind']>(bodies: Bodies, kind: K): BodyOf<K>[] =>
  bodies.filter((body): body is BodyOf<K> => body.kind === kind)
export const lastOf = <K extends ReviewBody['kind']>(
  bodies: Bodies,
  kind: K,
): BodyOf<K> | undefined => allOf(bodies, kind).at(-1)

const PREPARE_STEPS: readonly { readonly key: PrepareKey; readonly name: string }[] = [
  { key: 'source_pinned', name: 'freeze the source code' },
  { key: 'reviewers_ready', name: 'set up the reviewers' },
  { key: 'code_graph', name: "build the reviewers' code graph" },
  { key: 'leads_planned', name: 'decide what each lead gets' },
  { key: 'case_files_written', name: 'write the case files' },
]

function passBodyOf(bodies: Bodies, key: PassStepKey): PassBody | undefined {
  switch (key) {
    case 'source_pinned':
    case 'reviewers_ready':
    case 'code_graph':
    case 'leads_planned':
    case 'case_files_written':
      return lastOf(bodies, key)
    case 'release_world_state':
    case 'dispose_clones':
    case 'stop_refreshers':
    case 'release_forks':
      return allOf(bodies, 'disconnect_step').findLast(({ step }) => step === key)
  }
}

/** How a recorded step ended. */
function passStateOf(body: PassBody): StepState {
  switch (body.kind) {
    case 'reviewers_ready':
    case 'leads_planned':
    case 'case_files_written':
      return { kind: 'succeeded' }
    case 'disconnect_step':
    case 'source_pinned':
    case 'code_graph': {
      const { outcome } = body
      switch (outcome.kind) {
        case 'succeeded':
        case 'pinned':
        case 'built':
          return { kind: 'succeeded' }
        case 'left_to_run_owner':
          return { kind: 'not_run', why: 'another session owns the run' }
        case 'unpinned':
          return { kind: 'failed', why: outcome.detail }
        case 'not_ready':
          return { kind: 'failed', why: 'not ready in time' }
        case 'failed':
          return {
            ...{ kind: 'failed', why: 'error' in outcome ? outcome.error.message : outcome.reason },
          }
      }
    }
  }
}

/** The rows of one close's steps 2 or 3, those without a record included. */
const passRows = (
  attemptId: string,
  bodies: Bodies,
  steps: readonly Pick<PassStep, 'key' | 'name'>[],
): PassStep[] =>
  steps.map(({ key, name }) => {
    const body = passBodyOf(bodies, key)
    if (!body)
      return {
        ...{ key, name, stepId: null, state: NOT_REACHED },
        ...{ startedAt: null, durationMs: null },
      }
    const times = 'at' in body ? { startedAt: body.at, durationMs: 0 } : timesOf(body)
    return { key, name, stepId: `${attemptId}.${key}`, state: passStateOf(body), ...times }
  })

/** The recorded step a page asks for, or null when no close recorded it. */
export function findPassStep(
  events: readonly RunTimelineEvent[],
  stepId: string,
): { readonly attemptId: string; readonly row: PassStep; readonly body: PassBody } | null {
  for (const [attemptId, bodies] of readReviewBodies(events).attempts) {
    const row = passRows(attemptId, bodies, [...DISCONNECT_STEPS, ...PREPARE_STEPS]).find(
      step => step.stepId === stepId,
    )
    const body = row && passBodyOf(bodies, row.key)
    if (body) return { attemptId, row, body }
  }
  return null
}

/** Every packet one planned review was argued under: its own, and the one it was reopened under. */
const packetsOfReview = (
  reopenings: readonly BodyOf<'review_reopened'>[],
  packetSha256: string,
): ReadonlySet<string> =>
  new Set([
    packetSha256,
    ...reopenings.flatMap(body => (body.reopens === packetSha256 ? [body.packetSha256] : [])),
  ])

/** `live`: this close is still under way, so a review without an end is running. */
export function leadRows(attemptId: string, bodies: Bodies, live: boolean): LeadReviewRow[] {
  const settled = new Map(allOf(bodies, 'review_settled').map(body => [body.packetSha256, body]))
  const opened = new Map(allOf(bodies, 'review_opened').map(body => [body.packetSha256, body]))
  const reopenings = allOf(bodies, 'review_reopened')
  const turns = Map.groupBy(allOf(bodies, 'review_turn'), turn => turn.packetSha256)
  const origins = new Map(
    lastOf(bodies, 'lead_origins')?.leads.map(({ leadId, ...origin }) => [leadId, origin]),
  )
  return (lastOf(bodies, 'leads_planned')?.leads ?? []).map(({ decision, ...lead }) => {
    const known = { ...lead, teamOnly: { origin: origins.get(lead.leadId) ?? NOT_RECORDED } }
    const unasked = { reviewId: null, packetSha256: null, advisoryFlaw: null }
    const untimed = { startedAt: null, durationMs: null, factCheck: null, turns: [] }
    if (decision.kind !== 'reviewed') return { ...known, ...unasked, result: decision, ...untimed }
    const { packetSha256 } = decision
    const end = settled.get(packetSha256)
    const startedAt = opened.get(packetSha256)?.startedAt ?? null
    const result: LeadReviewRow['result'] = end?.result ?? {
      kind: startedAt === null ? 'not_reached' : live ? 'running' : 'did_not_finish',
    }
    return {
      ...{ ...known, reviewId: `${attemptId}.${packetSha256}`, packetSha256, result },
      advisoryFlaw: advisoryFlawOf(result.kind),
      ...(end?.timing.kind === 'ran' ? timesOf(end.timing) : { startedAt, durationMs: null }),
      factCheck: end?.factCheck ?? null,
      turns: [...packetsOfReview(reopenings, packetSha256)].flatMap(packet =>
        (turns.get(packet) ?? []).map(turn => turn.transcript),
      ),
    }
  })
}

const isFailure = ({ result: { kind } }: LeadReviewRow): boolean =>
  kind.startsWith('failed_') || kind === 'interrupted' || kind === 'did_not_finish'

function reviewState(bodies: Bodies, leads: readonly LeadReviewRow[], live: boolean): StepState {
  const skipped = lastOf(bodies, 'review_skipped')
  if (skipped) return { kind: 'not_run', why: skipped.reason }
  const ended = lastOf(bodies, 'review_ended')
  if (ended?.outcome.kind === 'failed') return { kind: 'failed', why: ended.outcome.error.message }
  const failures = leads.filter(isFailure).length
  if (failures > 0) return { kind: 'failed', why: `${failures} of ${leads.length} not reviewed` }
  if (ended) return { kind: 'succeeded' }
  return live && lastOf(bodies, 'review_opened') ? { kind: 'running' } : NOT_REACHED
}

function stepsByReview(
  bodies: Bodies,
  leads: readonly LeadReviewRow[],
  loopEndedAt: number | null,
  kindOf: ReviewTurnKindOf,
): PostLoopPass['reviewSteps'] {
  const partsOf = reviewPartsIn(bodies)
  return Object.fromEntries(
    leads.flatMap(({ reviewId, packetSha256, startedAt, durationMs, result: { kind } }) => {
      if (reviewId === null || packetSha256 === null || startedAt === null) return []
      if (kind === 'merged' || kind === 'not_reached') return []
      const span = { startedAt, durationMs, result: kind }
      const steps = reviewSteps(partsOf(packetSha256), span, loopEndedAt, kindOf)
      return steps.length ? [[reviewId, steps]] : []
    }),
  )
}

const loopEndTimes = endEndedSchema
  .pick({ attemptId: true, startedAt: true, durationMs: true })
  .strip()

/** The records of every close, oldest first. `loopEndedAt`: when the loop before each close had ended, if that was recorded. */
export function readReviewBodies(events: readonly RunTimelineEvent[]) {
  const attempts = new Map<string, ReviewBody[]>()
  const loopEnds = new Map<string, number>()
  /** A close and its loop have attempt IDs of their own: the loop that ended last before the plan is the close's. */
  const loopOf = new Map<string, string>()
  let latestLoop: string | null = null
  const lostByAttempt = new Map<string, number>()
  let unreadableRecords = 0
  for (const event of events) {
    if (event.kind === END_ENDED_EVENT) {
      const { data: end } = loopEndTimes.safeParse(event.detail)
      if (!end) continue // the loop's own reader counts it
      latestLoop = end.attemptId
      const endedAt = end.startedAt + end.durationMs
      loopEnds.set(latestLoop, Math.max(loopEnds.get(latestLoop) ?? -Infinity, endedAt))
    }
    if (event.kind !== REVIEW_EVENT) continue
    const parsed = reviewRecordSchema.safeParse(event.detail)
    if (!parsed.success) {
      unreadableRecords += 1
      continue
    }
    const { attemptId, body, lostWrites } = parsed.data
    const bodies = attempts.get(attemptId) ?? []
    attempts.set(attemptId, bodies)
    bodies.push(body)
    if (body.kind === 'leads_planned' && latestLoop !== null) loopOf.set(attemptId, latestLoop)
    lostByAttempt.set(attemptId, Math.max(lostByAttempt.get(attemptId) ?? 0, lostWrites))
  }
  const loopEndedAt = new Map(
    [...loopOf].map(([attemptId, loop]) => [attemptId, loopEnds.get(loop) ?? null]),
  )
  return { attempts, loopEndedAt, lostByAttempt, unreadableRecords }
}

/**
 * Every close that recorded one of these steps, oldest first. `clean` redacts once more before a record is served;
 * `liveAttempt` names the close that is still under way, if any. `kindOf` reads a reviewer's saved turn.
 */
export function buildPostLoopPasses(
  events: readonly RunTimelineEvent[],
  clean: Clean,
  liveAttempt: string | null,
  kindOf: ReviewTurnKindOf,
): {
  readonly passes: readonly PostLoopPass[]
  readonly lostByAttempt: ReadonlyMap<string, number>
  readonly unreadableRecords: number
} {
  const { attempts, loopEndedAt, lostByAttempt, unreadableRecords } = readReviewBodies(events)
  const passes = [...attempts].map(([attemptId, bodies]): PostLoopPass => {
    const live = attemptId === liveAttempt
    const leads = leadRows(attemptId, bodies, live)
    const skipped = lastOf(bodies, 'review_skipped')
    const pass: Omit<PostLoopPass, 'reviewSteps'> = {
      attemptId,
      disconnect: passRows(attemptId, bodies, DISCONNECT_STEPS),
      prepare: passRows(attemptId, bodies, PREPARE_STEPS),
      skipped: skipped ? { reason: skipped.reason, facts: skipped.facts } : null,
      reviewers: lastOf(bodies, 'reviewers_ready')?.reviewers ?? null,
      review: reviewState(bodies, leads, live),
      leads,
    }
    // The steps hold no recorded text.
    const reviewSteps = stepsByReview(bodies, leads, loopEndedAt.get(attemptId) ?? null, kindOf)
    return { ...cleanTexts(pass, clean), reviewSteps }
  })
  return { passes, lostByAttempt, unreadableRecords }
}
