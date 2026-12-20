/**
 * Proof-GT ring-fence (`PROOF-GT-10X-RESET: d`): one deterministic work-lane policy shared by the coord-backlog drainer
 * (coding-slot admission) and the merge train (enqueue lane), so Proof-GT streams never queue behind background churn.
 *
 * Work lanes, most urgent first:
 *   p0_fp       genuine P0 soundness / FP counterexample fix-forwards (`fix-p0-*`, `r305-*`, `emergency-*`, `red-lock*`) and,
 *               in the drainer, `p0` backlog rows / approved wave jobs;
 *   proof_gt    Proof-GT ceiling work: a ticket feeding the `proof_gt_ceiling` drum, a `recall` / `proof-gt` backlog row, a stream
 *               the drum auto-tagger's funnel match names (`pgt-*`, `recall-*`, `feat-proof-gt-*`, ...), or `pgt10x-*` /
 *               `c10*`;
 *   background  everything else (bug-hunt, QA, infra, docs, onboarding, ...).
 *
 * Drainer: while proof_gt work is live or dispatchable, non-background rows place first and background jobs hold at most
 * 30% of the coding slots (live coding WIP + the slots pool headroom admits this tick); the rest stay reserved for
 * proof_gt / p0_fp. With no proof_gt work the cap lifts (work-conserving). p0_fp is never capped.
 * Merge train: a proof_gt ticket is floored to `high` (merge-train-drum-autotag.mts still owns its drum tag, so it rides
 * the drum lane while `proof_gt_ceiling` is active); a drum-less background `high` is capped to `normal` while a proof_gt
 * ticket is queued or in flight. `critical` stays the critical-lane admission's alone (a name never admits critical).
 * The claim's starvation rotation and age boost are unchanged: lower lanes still get bounded turns.
 */
import { feedsProofGtFunnel, PROOF_GT_CEILING_DRUM } from './merge-train-drum-autotag.mts'
import type { DrumTag } from './merge-train-drum.mts'
import type { TicketPriority } from './merge-train-priority.mts'

export type WorkLane = 'p0_fp' | 'proof_gt' | 'background'

/** Background share of coding slots while proof_gt work is active (>= 70% reserved for proof_gt + p0_fp). */
const BACKGROUND_SLOT_SHARE = 0.3

const P0_FP_PREFIXES = Object.freeze(['fix-p0-', 'r305-', 'emergency-', 'red-lock'])
/** Proof-GT streams the drum auto-tagger's funnel tokens (`pgt`, `recall`, `proof-gt`, c104..c108) do not name. */
const PROOF_GT_EXTRA_PREFIXES = Object.freeze(['pgt10x-', 'c10'])

interface WorkLaneFacts {
  /** Stream key (`agents/` prefix stripped). */
  readonly stream: string
  /** Backlog track (`null` = not a backlog row, e.g. a queue ticket or a live DAG job). */
  readonly track: string | null
  /** Value-stream drum the work feeds (`null` = none). */
  readonly drumId: string | null
}

function workLaneOf(f: WorkLaneFacts): WorkLane {
  const stream = f.stream.replace(/^agents\//, '')
  if (P0_FP_PREFIXES.some(p => stream.startsWith(p))) return 'p0_fp'
  if (f.drumId === PROOF_GT_CEILING_DRUM || f.track === 'recall' || f.track === 'proof-gt')
    return 'proof_gt'
  if (feedsProofGtFunnel([stream])) return 'proof_gt'
  return PROOF_GT_EXTRA_PREFIXES.some(p => stream.startsWith(p)) ? 'proof_gt' : 'background'
}

/**
 * A backlog row's (or approved wave job's) lane: its id is its stream. A `p0` row (approved wave jobs are `p0` rows)
 * is p0_fp work, never capped: the war room admits exactly these beside proof_gt.
 */
export const workLaneOfItem = (item: {
  readonly id: string
  readonly track: string
  readonly priority: string
}): WorkLane =>
  item.priority === 'p0' && item.track !== 'recall'
    ? 'p0_fp'
    : workLaneOf({ stream: item.id, track: item.track, drumId: null })

/** A live coding job's lane (live DAG jobs carry only their stream). */
const liveLane = (stream: string | null): WorkLane | null =>
  stream === null ? null : workLaneOf({ stream, track: null, drumId: null })

/**
 * The ring-fence of one drainer plan: `active` while a proof_gt job is live or a proof_gt candidate is dispatchable
 * this tick (an open row nothing can dispatch never idles the fleet); then `order` (candidate indexes) places every
 * non-background candidate before any background one (stable). Inactive: identity order, no cap (work-conserving).
 */
export function planRingFence(
  lanes: readonly WorkLane[],
  liveStreams: readonly (string | null)[],
): { readonly active: boolean; readonly order: readonly number[] } {
  const indexes = lanes.map((_, i) => i)
  const active = lanes.includes('proof_gt') || liveStreams.some(s => liveLane(s) === 'proof_gt')
  if (!active) return { active, order: indexes }
  const bg = (i: number) => lanes[i] === 'background'
  return { active, order: [...indexes.filter(i => !bg(i)), ...indexes.filter(bg)] }
}

/**
 * The admitted candidate indexes (into `lanes`, placement order) that survive the background cap. Total coding slots
 * = live coding WIP + every slot pool headroom admitted this tick; while `active`, background holds at most
 * floor(30% x total) of them (live background jobs count first). Fenced slots stay free for proof_gt / p0_fp.
 */
export function ringFenceAdmitted(
  admitted: readonly number[],
  fence: {
    readonly lanes: readonly WorkLane[]
    readonly liveWip: number
    readonly liveStreams: readonly (string | null)[]
    readonly active: boolean
  },
): readonly number[] {
  if (!fence.active) return admitted
  const budget = Math.floor(BACKGROUND_SLOT_SHARE * (fence.liveWip + admitted.length))
  let background = fence.liveStreams.filter(s => liveLane(s) === 'background').length
  return admitted.filter(index => {
    if (fence.lanes[index] !== 'background') return true
    return background < budget ? (background++, true) : false
  })
}

export interface FencedTicketLane {
  readonly priority: TicketPriority
  /** Set when the ring-fence moved the lane (the enqueue logs it). */
  readonly moved: { readonly from: TicketPriority; readonly lane: WorkLane } | null
}

/**
 * The merge-train lane of an admitted enqueue. proof_gt: floored to `high` (the drum auto-tagger owns its drum tag).
 * background: a drum-less `high` is capped to `normal` while `proofGtQueued` (a drum feeder is the DBR bottleneck:
 * never capped). p0_fp / critical: unchanged.
 */
export function fenceTicketLane(
  stream: string,
  admitted: { readonly priority: TicketPriority; readonly drum: DrumTag },
  proofGtQueued: boolean,
): FencedTicketLane {
  const { priority, drum } = admitted
  const drumId = drum.kind === 'feeds' ? drum.drumId : null
  const lane = workLaneOf({ stream, track: null, drumId })
  if (priority === 'critical' || lane === 'p0_fp') return { priority, moved: null }
  if (lane === 'proof_gt')
    return { priority: 'high', moved: priority === 'high' ? null : { from: priority, lane } }
  if (priority === 'high' && proofGtQueued && drumId === null)
    return { priority: 'normal', moved: { from: priority, lane } }
  return { priority, moved: null }
}

/** Does the train hold a queued / in-flight proof_gt ticket (the background `high` cap's trigger)? */
export function proofGtTicketQueued(
  entries: readonly {
    readonly stream?: unknown
    readonly branch?: unknown
    readonly state?: unknown
    readonly drum?: unknown
  }[],
): boolean {
  return entries.some(e => {
    if (e.state !== 'queued' && e.state !== 'in_flight') return false
    const drum = e.drum as { kind?: unknown; drumId?: unknown } | undefined
    const drumId = drum?.kind === 'feeds' && typeof drum.drumId === 'string' ? drum.drumId : null
    const stream = String(e.stream ?? e.branch ?? '')
    return workLaneOf({ stream, track: null, drumId }) === 'proof_gt'
  })
}
