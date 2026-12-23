/**
 * Coding-swarm source leads -> the host's durable run board (`kernel.postSourceLead`) at emission time. Audit workers
 * hand off leads via `kovo-board lead` and their final text reply; both otherwise live only in the in-memory
 * `SwarmBoard` / worker summary, which `pool.dispose()` / `board.dispose()` clear at run shutdown.
 *
 *   - `board_lead`  -> the worker's OWN lead events read back from the run's one board after a successful
 *                      `kovo-board` command (incremental cursor: each lead persists exactly once; argv never re-parsed).
 *   - `final_reply` -> a child session's text-only final reply, persisted before its session ends (the Root's
 *                      replies never end its session, so it has none). An `audit` child's reply is ALSO posted as a
 *                      live board lead on its spawn area, so overlapping verify workers and the Root's `openLeads` see
 *                      it at once.
 *   - `wire_fact`   -> a host-authored lead (`workerId: 'host'`) for one bound wire anomaly of the run's route ledger
 *                      (`SwarmRouteLedger.onAnomaly` -> `postWireFactLead`), anchored to its exact route.
 */
import type { MinimalSwarmRuntime } from './worker-loop.ts'
import {
  leadRouteOf,
  ROOT_ONLY_LEAD_AREA,
  UNANCHORED_LEAD,
  type SwarmBoard,
} from './swarm-board.ts'
import { renderWireAnomaly, type WireAnomaly } from './swarm-route-ledger.ts'
import type { SwarmSessionRole } from './root-session.ts'
import { assertNever } from './seam-contracts.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'
import { runKovoBoardCommand } from './kovo-board-command.ts'

export interface SourceLeadEmitterOptions {
  readonly rt: MinimalSwarmRuntime
  readonly board: SwarmBoard
  readonly workerId: string
  readonly area: string
  readonly role: SwarmSessionRole
}

/** The emitting session's role mode (`audit` / `verify` child, or `root`). */
function modeOf(role: SwarmSessionRole): string {
  switch (role.kind) {
    case 'root':
      return 'root'
    case 'child':
      return role.mode
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/** One worker session's source-lead emitter (its board cursor is session-scoped; no per-run state outlives it). */
export class SourceLeadEmitter {
  private readonly o: SourceLeadEmitterOptions
  private cursor = 0

  constructor(o: SourceLeadEmitterOptions) {
    this.o = o
  }

  /** One `kovo-board` command on the run's board; a successful one persists the worker's new lead posts. */
  runBoardCommand(argv: readonly string[], stdin: string | undefined): CodingSwarmToolOutput {
    const out = runKovoBoardCommand(this.o.board, this.o.workerId, argv, stdin)
    if (out.exitCode === 0) this.persistOwnLeads()
    return out
  }

  /** Persist every lead this worker posted on the board since the previous call. */
  private persistOwnLeads(): void {
    const { cursor, events } = this.o.board.readDeltaSince(this.cursor)
    this.cursor = cursor
    for (const e of events) {
      if (e.kind !== 'note' || e.audience !== 'lead' || e.workerId !== this.o.workerId) continue
      this.emit('board_lead', e.targetArea, e.text)
    }
  }

  /**
   * A child's final text reply (its session's last word); a blank reply carries no lead. An `audit` child's reply also
   * enters the live board as a lead on its spawn area (its own earlier leads are persisted first, then the cursor
   * skips this post so it is never re-persisted as a `board_lead`).
   */
  finalReply(text: string): void {
    const { role, board, workerId, area } = this.o
    if (role.kind !== 'child' || !text.trim()) return
    if (role.mode === 'audit') {
      this.persistOwnLeads()
      board.postLead(workerId, area, text, UNANCHORED_LEAD) // a repeat is `board.lead_duplicate`
      this.cursor = board.head
    }
    this.emit('final_reply', null, text)
  }

  private emit(
    source: 'board_lead' | 'final_reply',
    targetArea: string | null,
    text: string,
  ): void {
    const { rt, workerId, area, role } = this.o
    // Raw worker text: the persistence binding (`bindSwarmLeadPersistence`) redacts it, then encodes it as inert text.
    rt.kernel.postSourceLead({ workerId, mode: modeOf(role), area, targetArea, text, source })
  }
}

/** Who posts a wire-fact lead and where: the host id and the area its lead targets (the Root's whole-target area). */
export interface WireFactLeadSink {
  readonly rt: Pick<MinimalSwarmRuntime, 'kernel'>
  readonly board: SwarmBoard
  readonly workerId: string
  readonly area: string
}

/**
 * One bound wire anomaly -> a host-authored board lead (anchored to its exact route, so only a confirmation of that
 * operation settles it) plus its durable `wire_fact` source lead. The ledger hands each anomaly over exactly once. A
 * browser `unexplored_template` is a coverage fact, not a wire differential: only the Root reads it, and dispatches it.
 */
export function postWireFactLead(sink: WireFactLeadSink, a: WireAnomaly): void {
  const { rt, board, workerId, area } = sink
  const text = renderWireAnomaly(a)
  const anchor = { route: leadRouteOf(`${a.method} ${a.pathTemplate}`), oracle: null }
  const targetArea = a.kind === 'unexplored_template' ? ROOT_ONLY_LEAD_AREA : area
  if (board.postLead(workerId, targetArea, text, anchor).kind === 'duplicate') return
  rt.kernel.postSourceLead({
    workerId,
    mode: 'host',
    area,
    targetArea,
    text,
    source: 'wire_fact',
  })
}
