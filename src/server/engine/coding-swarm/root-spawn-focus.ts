/**
 * `spawn_worker` focus arguments (`duty`, `lead`, `attempt`, `fork_from`) as one parsed host value, split out of `root-orchestration.ts`: the
 * pass@k attempt slot (`SwarmBoard.claimAttempt`) and the focus lines that open the worker brief
 * (`renderWorkerFocusLines`, never the system prompt: KV prefix). A malformed argument is a usage string; `lead: 0`
 * (board seqs start at 1) and an empty or single-attempt `attempt` (`{}`, `k <= 1`) mean omitted,
 * like `null`; any other seq that is not a board lead is a raw `[host facts]` refusal naming the plain-spawn recovery
 * and the board's lead seqs. The duty (`worker-mode.ts`) is required: an omitted or `null` one is a usage string, never a default.
 * `fork_from` names the auditor or prover whose context a prover opens on
 * (`worker-context-fork.ts`); whether that worker has one is the orchestrator's to say.
 */
import { renderAnchorPacket, type LeadPacketReader } from './anchor-packet-attach.ts'
import type { LeadWireRead } from './board-lead-lifecycle.ts'
import { renderWorkerFocusLines } from './coordinator-prompts.ts'
import {
  attemptSlotLabel,
  renderSwarmBoardEvent,
  type AttemptClaim,
  type AttemptGroup,
  type AttemptLease,
  type SwarmBoard,
  type SwarmBoardEvent,
} from './swarm-board.ts'
import { boardLeadRows } from './root-finish-telemetry.ts'
import {
  formatConfirmedFootholdsLine,
  formatPolicySealedFootholdsLine,
} from './root-open-work-lines.ts'
import type { LiveWorkerSlots } from './root-worker-slots.ts'
import type { LeadSourcePacket } from './source-route-sink.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import { readLedgerRows } from './source-leads.ts'
import {
  FORKED_PROVER_LINE,
  SUB_WORKER_DUTIES,
  workerDutyLine,
  type SubWorkerDuty,
} from './worker-mode.ts'
import { forkBranchFactor } from './worker-prefix-fork.ts'

/** One worker's focus (`attempt`, `lead` and `packet` all `null` = a plain spawn). */
export interface SpawnFocus {
  readonly duty: SubWorkerDuty
  readonly attempt: AttemptGroup | null
  /** The worker whose context the prover was asked to open on (`null`: the auditor that posted its lead, if one did). */
  readonly forkFrom: string | null
  /** The followed `kovo-board lead` event. */
  readonly lead: Extract<
    SwarmBoardEvent,
    { readonly kind: 'note'; readonly audience: 'lead' }
  > | null
  /** The source lines the followed lead was anchored on (`null`: none attached). */
  readonly packet: LeadSourcePacket | null
}

const USAGE =
  'spawn_worker: lead (an existing kovo-board lead seq >= 1) and attempt ({ group: non-empty string, k: integer >= 2 }) ' +
  `are optional: omit both for an area spawn; duty is required, ${SUB_WORKER_DUTIES.join(' or ')} (a lead, an attempt or a ` +
  'fork_from always goes to a prover); fork_from is the worker id of an auditor or prover (w3); there is no mode argument'

/** Parse the focus arguments against the board (`string` = the refusal text to return as the tool output). */
export function parseSpawnFocus(
  args: Readonly<Record<string, unknown>>,
  board: SwarmBoard,
  leadPacket: LeadPacketReader,
): SpawnFocus | string {
  const { lead, attempt, mode } = args
  // A model that asks for a mode must read that there is none, never have the argument dropped.
  if (mode != null) return USAGE
  const parsedAttempt = attempt == null ? null : attemptOf(attempt)
  if (parsedAttempt === 'invalid') return USAGE
  if (lead != null && !(typeof lead === 'number' && Number.isInteger(lead))) return USAGE
  const leadEvent = lead == null || lead === 0 ? null : boardLeadAt(board, lead)
  if (typeof leadEvent === 'string') return leadEvent
  const { fork_from: rawFork } = args
  if (rawFork != null && typeof rawFork !== 'string') return USAGE
  const forkFrom = rawFork?.trim() || null
  const settles = leadEvent !== null || parsedAttempt !== null || forkFrom !== null
  const duty = SUB_WORKER_DUTIES.find(d => d === args.duty)
  if (duty === undefined || (duty === 'auditor' && settles)) return USAGE
  const packet = leadEvent === null ? null : leadPacket(leadEvent.seq)
  return {
    duty,
    attempt: parsedAttempt,
    forkFrom,
    lead: leadEvent,
    packet,
  }
}

/** `null` = omitted: `{}` and an integer `k <= 1` ask for no parallel attempts, so they are a plain spawn. */
function attemptOf(raw: unknown): SpawnFocus['attempt'] | 'invalid' {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return 'invalid'
  if (Object.keys(raw).length === 0) return null
  const { group, k } = Object.fromEntries(Object.entries(raw))
  const plainGroup = group === undefined || typeof group === 'string'
  if (plainGroup && typeof k === 'number' && Number.isInteger(k) && k <= 1) return null
  if (typeof group !== 'string' || group.trim() === '') return 'invalid'
  if (typeof k !== 'number' || !Number.isInteger(k)) return 'invalid'
  return { group: group.trim(), k }
}

function boardLeadAt(board: SwarmBoard, seq: number): NonNullable<SpawnFocus['lead']> | string {
  const event = seq >= 1 && seq <= board.head ? board.readDeltaSince(seq - 1).events[0] : undefined
  if (event?.kind === 'note' && event.audience === 'lead') return event
  const leads = boardLeadRows(board.leads.rows()).map(l => `#${l.seq}`)
  return (
    `[host facts] spawn_worker refused: board #${seq} is not a kovo-board lead (board head #${board.head}); ` +
    `omit lead for a plain area spawn; existing board leads: ${leads.join(', ') || 'none'}`
  )
}

/** The brief a fresh worker opens on: its duty line, its focus lines, the lead's source lines, then its own brief. */
export const focusedWorkerBrief = (
  f: SpawnFocus,
  lease: AttemptLease | null,
  brief: string,
): string => briefOn(workerDutyLine(f.duty), f, lease, brief)

/**
 * Whether the forked worker read the source its prover needs: it posted the followed lead, or, with no lead followed, it
 * worked the very area the prover is sent to. A lead somebody else posted, or another area, is on code the inherited
 * history may not hold.
 */
export function isSameAreaLeadFork(
  parentWorkerId: string | undefined,
  leadWorkerId: string | undefined,
  parentArea: string | undefined,
  area: string,
): boolean {
  if (parentWorkerId === undefined) return false
  return leadWorkerId === undefined ? parentArea === area : leadWorkerId === parentWorkerId
}

/** The same for a prover whose history already holds that source reading ({@link isSameAreaLeadFork}): no step of it reads that again. */
export const forkedProverBrief = (
  f: SpawnFocus,
  lease: AttemptLease | null,
  brief: string,
): string => briefOn(FORKED_PROVER_LINE, f, lease, brief)

function briefOn(
  dutyLine: string,
  f: SpawnFocus,
  lease: AttemptLease | null,
  brief: string,
): string {
  const lines = renderWorkerFocusLines({
    attempt: lease,
    leadLine: f.lead === null ? null : renderSwarmBoardEvent(f.lead),
  })
  const source = f.packet === null ? [] : [renderAnchorPacket(f.packet)]
  return [dutyLine, ...lines, ...source, brief].join('\n')
}

/**
 * `brief`, then what `parent` proved, as the Root's own lines spell it: a prover that could not open on its context still
 * reads what it is to build on. Unchanged when `parent` is `null` or proved nothing.
 */
export function withParentFootholds(
  brief: string,
  parent: string | null,
  { leads }: Pick<SwarmBoard, 'leads'>,
): string {
  const ofParent = (row: { readonly workerId: string }): boolean => row.workerId === parent
  const lines = [
    formatConfirmedFootholdsLine(leads.confirmations.filter(ofParent)),
    formatPolicySealedFootholdsLine(leads.sealedFootholds.filter(ofParent)),
  ].filter(line => line !== null)
  if (lines.length === 0) return brief
  const head =
    `[host facts] ${parent}'s context was too long to hand on, so you start without it. What it proved is below. Its ` +
    'objects and tokens do not exist in your rounds: create them again in `kovo.setup`. ' +
    'A policy_sealed round id is never a `--parent-receipt`.'
  return [brief, head, ...lines].join('\n')
}

/** ` attempt_fork_room=<n>`: how many forks of the attempt group the live slots still hold (empty: no attempt). */
export const attemptForkRoom = (
  { attempt }: SpawnFocus,
  { provers, activeProvers }: LiveWorkerSlots,
): string =>
  attempt === null
    ? ''
    : ` attempt_fork_room=${forkBranchFactor(attempt.k, provers, activeProvers)}`

/**
 * Take the lead for the prover before it launches, so no two spawns start on one: the refusal naming its holder, else `null`.
 * The attempts of a pass@k group share their lead unclaimed, and one that is settled, or reproduced and still to be proved, has
 * no claim to take. A launch that fails gives the claim back (`stopped`). `plane`: whose route ledger says what was sent before
 * the claim (`null`: no run plane is bound, so nothing was).
 */
export function claimSpawnLead(
  board: SwarmBoard,
  workerId: string,
  { attempt, lead }: SpawnFocus,
  plane: Pick<RunSharedPlane, 'hostDir'> | null,
  count: (name: string) => void,
): string | null {
  if (attempt !== null || lead === null) return null
  const { seq } = lead
  const readWire = (cursor: number): LeadWireRead =>
    plane === null
      ? { rows: [], cursor }
      : readLedgerRows(plane.hostDir, cursor, () => count('board.route_ledger_row_unparsable'))
  if (board.leads.claim(seq, workerId, { readWire }).kind === 'claimed') return null
  const held = board.leads.activeClaims().find(c => c.kind === 'lead' && c.lead.seq === seq)
  if (held === undefined) return null
  count('root.spawn.refused_lead_claimed')
  return `[host facts] spawn_worker refused: lead #${seq} is claimed by ${held.workerId}`
}

/** Why a spawn got no pass@k slot of its attempt group. */
export function attemptRefusal(
  claim: Exclude<AttemptClaim, { readonly kind: 'claimed' }>,
  { group, k }: AttemptGroup,
  area: string,
): string {
  const refused = `[host facts] spawn_worker refused: attempt group '${group}'`
  switch (claim.kind) {
    case 'attempt_k_mismatch':
      return `${refused} was declared with k=${claim.k}`
    case 'slots_held':
      return `${refused} has all k=${k} slots running on area '${area}'`
    default:
      return assertNever(claim, 'AttemptClaim')
  }
}

/** ` attempt=<group>#<slot>/<k> lead=#<seq>` suffix of the spawn result (empty for a plain spawn). */
export function spawnFocusFacts(f: SpawnFocus, lease: AttemptLease | null): string {
  return [
    lease === null ? '' : ` attempt=${attemptSlotLabel(lease)}`,
    f.lead === null ? '' : ` lead=#${f.lead.seq}`,
  ].join('')
}
