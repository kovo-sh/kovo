/**
 * `spawn_worker` focus arguments (`lens`, `lead`, `attempt`) as one parsed host value, split out of
 * `root-orchestration.ts`: the composite verify lease lane (`(area, lens, attempt slot)`, `SwarmBoard.claimLease`) and
 * the focus lines that open the worker brief (`renderWorkerFocusLines`, never the system prompt: KV prefix). A malformed
 * argument is a usage string; a lead that is not a board lead, or a route-less one off the area, a raw `[host facts]` line.
 */
import { renderWorkerFocusLines } from './coordinator-prompts.ts'
import { SWARM_LENSES, type SwarmLens } from './coordinator-tool-surface.ts'
import {
  GENERAL_LANE,
  leaseAreasOverlap,
  renderSwarmBoardEvent,
  type HeldLease,
  type LeaseLane,
  type SwarmBoard,
  type SwarmBoardEvent,
} from './swarm-board.ts'

/** A parsed `spawn_worker` focus (every member `null` = a general, primary, lead-less spawn). */
export interface SpawnFocus {
  readonly lens: SwarmLens | null
  readonly attempt: { readonly group: string; readonly k: number } | null
  /** The followed `kovo-board lead` event. */
  readonly lead: Extract<
    SwarmBoardEvent,
    { readonly kind: 'note'; readonly audience: 'lead' }
  > | null
}

const isLens = (v: unknown): v is SwarmLens => SWARM_LENSES.some(l => l === v)

const USAGE =
  'spawn_worker: lens (' +
  SWARM_LENSES.join(' | ') +
  '), lead (a board lead seq) and attempt ({ group: non-empty string, k: integer >= 2 }, verify only) are optional'

/** Parse the focus arguments against the board (`string` = the refusal text to return as the tool output). */
export function parseSpawnFocus(
  args: Readonly<Record<string, unknown>>,
  verify: boolean,
  area: string,
  board: SwarmBoard,
): SpawnFocus | string {
  const { lens, lead, attempt } = args
  if (lens != null && !isLens(lens)) return USAGE
  const parsedAttempt = attempt == null ? null : attemptOf(attempt)
  if (parsedAttempt === 'invalid' || (parsedAttempt !== null && !verify)) return USAGE
  if (lead != null && !(typeof lead === 'number' && Number.isInteger(lead))) return USAGE
  const leadEvent = lead == null ? null : boardLeadAt(board, lead)
  if (typeof leadEvent === 'string') return leadEvent
  // A lead's exact route already scopes the follow-up; a route-less lead is only located by its area.
  if (leadEvent?.route === null && !leaseAreasOverlap(leadEvent.targetArea, area))
    return `[host facts] spawn_worker refused: area '${area}' does not overlap lead #${leadEvent.seq} area '${leadEvent.targetArea}'`
  return { lens: lens ?? null, attempt: parsedAttempt, lead: leadEvent }
}

function attemptOf(raw: unknown): SpawnFocus['attempt'] | 'invalid' {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return 'invalid'
  const { group, k } = Object.fromEntries(Object.entries(raw))
  if (typeof group !== 'string' || group.trim() === '') return 'invalid'
  if (typeof k !== 'number' || !Number.isInteger(k) || k < 2) return 'invalid'
  return { group: group.trim(), k }
}

function boardLeadAt(board: SwarmBoard, seq: number): NonNullable<SpawnFocus['lead']> | string {
  const event = seq >= 1 && seq <= board.head ? board.readDeltaSince(seq - 1).events[0] : undefined
  if (event?.kind === 'note' && event.audience === 'lead') return event
  return `[host facts] spawn_worker refused: board #${seq} is not a kovo-board lead (board head #${board.head})`
}

/** The composite lease lane a verify spawn claims. */
export function spawnFocusLane(f: SpawnFocus): LeaseLane {
  const lens = f.lens ?? GENERAL_LANE.lens
  return f.attempt === null
    ? { kind: 'primary', lens }
    : { kind: 'attempt', lens, group: f.attempt.group, k: f.attempt.k }
}

/** The brief the worker opens on: its focus lines, then the Root's own brief. */
export function focusedWorkerBrief(f: SpawnFocus, lease: HeldLease | null, brief: string): string {
  const slot = lease?.lane.kind === 'attempt' ? lease.slot : 0
  const lines = renderWorkerFocusLines({
    lens: f.lens,
    attempt: f.attempt === null ? null : { ...f.attempt, slot },
    leadLine: f.lead === null ? null : renderSwarmBoardEvent(f.lead),
  })
  return [...lines, brief].join('\n')
}

/** ` lens=<l> attempt=<group>#<slot>/<k> lead=#<seq>` suffix of the spawn result (empty for a general spawn). */
export function spawnFocusFacts(f: SpawnFocus, lease: HeldLease | null): string {
  return [
    f.lens === null ? '' : ` lens=${f.lens}`,
    f.attempt === null || lease === null
      ? ''
      : ` attempt=${f.attempt.group}#${lease.slot}/${f.attempt.k}`,
    f.lead === null ? '' : ` lead=#${f.lead.seq}`,
  ].join('')
}
