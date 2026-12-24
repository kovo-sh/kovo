/**
 * `spawn_worker` focus arguments (`mode`, `lead`, `attempt`) as one parsed host value, split out of `root-orchestration.ts`: the
 * pass@k attempt slot (`SwarmBoard.claimAttempt`) and the focus lines that open the worker brief
 * (`renderWorkerFocusLines`, never the system prompt: KV prefix). A malformed argument is a usage string; `lead: 0`
 * (board seqs start at 1) means omitted, like `null`; any other seq that is not a board lead is a raw `[host facts]`
 * refusal naming the plain-spawn recovery and the board's lead seqs.
 */
import { renderAnchorPacket, type LeadPacketReader } from './anchor-packet-attach.ts'
import { renderWorkerFocusLines } from './coordinator-prompts.ts'
import {
  attemptSlotLabel,
  renderSwarmBoardEvent,
  type AttemptGroup,
  type AttemptLease,
  type SwarmBoard,
  type SwarmBoardEvent,
} from './swarm-board.ts'
import { boardLeadRows } from './root-finish-telemetry.ts'
import type { LeadSourcePacket } from './source-route-sink.ts'
import { renderWorkerModeLine, workerModeOf, type WorkerMode } from './worker-mode.ts'

/** A parsed `spawn_worker` focus (`attempt`, `lead` and `packet` all `null` = a plain spawn). */
export interface SpawnFocus {
  /** What the worker's brief asks for: the explicit argument, else `prover` on a lead and `finder` without one. */
  readonly mode: WorkerMode
  readonly attempt: AttemptGroup | null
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
  "are optional, and so is mode ('finder' | 'prover')"

/** Parse the focus arguments against the board (`string` = the refusal text to return as the tool output). */
export function parseSpawnFocus(
  args: Readonly<Record<string, unknown>>,
  board: SwarmBoard,
  leadPacket: LeadPacketReader,
): SpawnFocus | string {
  const { lead, attempt, mode: rawMode } = args
  const parsedAttempt = attempt == null ? null : attemptOf(attempt)
  if (parsedAttempt === 'invalid') return USAGE
  if (lead != null && !(typeof lead === 'number' && Number.isInteger(lead))) return USAGE
  const leadEvent = lead == null || lead === 0 ? null : boardLeadAt(board, lead)
  if (typeof leadEvent === 'string') return leadEvent
  const mode = workerModeOf(rawMode, leadEvent !== null)
  if (mode === 'invalid') return USAGE
  const packet = leadEvent === null ? null : leadPacket(leadEvent.seq, 'spawn')
  return { mode, attempt: parsedAttempt, lead: leadEvent, packet }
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
  const leads = boardLeadRows(board.readDeltaSince(0).events).map(l => `#${l.seq}`)
  return (
    `[host facts] spawn_worker refused: board #${seq} is not a kovo-board lead (board head #${board.head}); ` +
    `omit lead for a plain area spawn; existing board leads: ${leads.join(', ') || 'none'}`
  )
}

/** The brief the worker opens on: its mode line, its focus lines, the lead's source lines, then the Root's own brief. */
export function focusedWorkerBrief(
  f: SpawnFocus,
  lease: AttemptLease | null,
  brief: string,
): string {
  const lines = renderWorkerFocusLines({
    attempt: lease,
    leadLine: f.lead === null ? null : renderSwarmBoardEvent(f.lead),
  })
  const source = f.packet === null ? [] : [renderAnchorPacket(f.packet)]
  return [renderWorkerModeLine(f.mode), ...lines, ...source, brief].join('\n')
}

/** ` attempt=<group>#<slot>/<k> lead=#<seq>` suffix of the spawn result (empty for a plain spawn). */
export function spawnFocusFacts(f: SpawnFocus, lease: AttemptLease | null): string {
  return [
    lease === null ? '' : ` attempt=${attemptSlotLabel(lease)}`,
    f.lead === null ? '' : ` lead=#${f.lead.seq}`,
  ].join('')
}
