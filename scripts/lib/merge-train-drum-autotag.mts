/**
 * Drum auto-tagging (RECALL-GT-TURBO: b). While the value-stream DBR engine's active drum
 * (`<gate state>/value-stream-drum.json`, merge-train-drum.mts `readActiveDrum`) is `proof_gt_ceiling`, a merge-train
 * ticket whose stream / title names the Proof-GT recall funnel (`proof-gt`, `pgt`, `recall`, `c104`..`c108` as whole
 * tokens) feeds that drum: its ticket carries `drum=proof_gt_ceiling` and ranks in the train's drum lane.
 *
 * Only `high` tickets may feed a drum (merge-train-drum.mts `resolveTicketDrum`). An auto-tagged ticket with no
 * requested merge lane is promoted to `high`; an explicitly requested non-`high` lane is respected (no tag,
 * `lane_not_high`). An explicit drum always wins and is validated by the queue's own resolver. Shared by both
 * enqueue paths: kovo-dispatch (`applyDispatchDrumAutoTag`) and merge-stream.sh -> merge-train-land.mts.
 */
import type { ActiveDrum } from './merge-train-drum.mts'
import { parseTicketPriority, type TicketPriority } from './merge-train-priority.mts'

export const PROOF_GT_CEILING_DRUM = 'proof_gt_ceiling'

/** Whole label tokens naming the Proof-GT recall funnel (the `proof-gt` pair is matched as adjacent tokens). */
const FUNNEL_TOKENS: ReadonlySet<string> = new Set([
  'pgt',
  'recall',
  'c104',
  'c105',
  'c106',
  'c107',
  'c108',
])

function labelTokens(label: string): string[] {
  return label
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
}

/** True when any label (stream, branch, title) names the Proof-GT recall funnel. */
export function feedsProofGtFunnel(labels: readonly (string | null | undefined)[]): boolean {
  return labels.some(label => {
    if (!label) return false
    const t = labelTokens(label)
    return t.some((tok, i) => FUNNEL_TOKENS.has(tok) || (tok === 'proof' && t[i + 1] === 'gt'))
  })
}

export type DrumDecision =
  | {
      readonly kind: 'explicit'
      readonly drumId: string
      readonly priority: TicketPriority | undefined
    }
  | {
      readonly kind: 'auto'
      readonly drumId: string
      readonly priority: 'high'
      /** True when the ticket had no requested merge lane and is promoted to `high`. */
      readonly promoted: boolean
    }
  | {
      readonly kind: 'none'
      readonly reason: 'no_match' | 'no_active_drum' | 'other_drum' | 'lane_not_high'
      readonly priority: TicketPriority | undefined
    }

export interface DrumDecisionInput {
  /** The explicitly requested drum id (`undefined` = none requested). */
  readonly drum: string | undefined
  /** The requested (normalized) merge lane; `undefined` = the train default. */
  readonly priority: TicketPriority | undefined
  readonly labels: readonly (string | null | undefined)[]
  readonly active: ActiveDrum
}

/** The drum + merge lane a ticket enqueues with. Pure. */
export function decideTicketDrum(input: DrumDecisionInput): DrumDecision {
  const { drum, priority, labels, active } = input
  if (drum !== undefined) return { kind: 'explicit', drumId: drum, priority }
  if (!feedsProofGtFunnel(labels)) return { kind: 'none', reason: 'no_match', priority }
  if (active.kind !== 'active') return { kind: 'none', reason: 'no_active_drum', priority }
  if (active.drumId !== PROOF_GT_CEILING_DRUM)
    return { kind: 'none', reason: 'other_drum', priority }
  if (priority !== undefined && priority !== 'high')
    return { kind: 'none', reason: 'lane_not_high', priority }
  return { kind: 'auto', drumId: active.drumId, priority: 'high', promoted: priority === undefined }
}

/** One telemetry line for an auto-tag or a funnel match left untagged; null when nothing matched. */
export function drumDecisionLine(stream: string, d: DrumDecision): string | null {
  if (d.kind === 'auto')
    return `DRUM_AUTOTAG stream=${stream} drum=${d.drumId} priority=high promoted=${d.promoted ? 1 : 0}`
  if (d.kind === 'none' && d.reason !== 'no_match')
    return `DRUM_AUTOTAG_SKIPPED stream=${stream} reason=${d.reason}`
  return null
}

/** The fields of a kovo-dispatch job the auto-tag reads and writes. */
interface DispatchDrumJob {
  stream: string
  title?: string
  drum?: string
  mergePriority?: string
  priority?: string
}

/**
 * Auto-tag parsed kovo-dispatch jobs IN PLACE (DAG nodes hold the same job objects): a funnel job without an explicit
 * drum gets `drum`, and `mergePriority: 'high'` when no merge lane was requested. Returns the telemetry lines.
 */
export function applyDispatchDrumAutoTag(
  jobs: DispatchDrumJob[],
  ctx: {
    readonly mergePriority: string | undefined
    readonly priority: TicketPriority | undefined
    readonly waveTitle: string | undefined
    readonly active: ActiveDrum
  },
): string[] {
  const lines: string[] = []
  for (const job of jobs) {
    const lane = job.mergePriority ?? ctx.mergePriority ?? job.priority ?? ctx.priority
    const d = decideTicketDrum({
      drum: job.drum,
      priority: parseTicketPriority(lane) ?? undefined,
      labels: [job.stream, job.title, ctx.waveTitle],
      active: ctx.active,
    })
    if (d.kind === 'auto') {
      job.drum = d.drumId
      if (d.promoted) job.mergePriority = 'high'
    }
    const line = drumDecisionLine(job.stream, d)
    if (line) lines.push(line)
  }
  return lines
}
