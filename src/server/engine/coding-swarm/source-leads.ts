/**
 * Coding-swarm source leads -> the host's durable run board (`kernel.postSourceLead`) at emission time. Workers
 * hand off leads via `kovo-board lead` and their final text reply; both otherwise live only in the in-memory
 * `SwarmBoard` / worker summary, which `pool.dispose()` / `board.dispose()` clear at run shutdown.
 *
 *   - `board_lead`  -> the worker's OWN lead events read back from the run's one board after a successful
 *                      `kovo-board` command (incremental cursor: each lead persists exactly once; argv never re-parsed).
 *   - `final_reply` -> a child session's text-only final reply, persisted before its session ends (the Root's
 *                      replies never end its session, so it has none).
 *   - `wire_fact`   -> a host-authored lead (`workerId: 'host'`) for one bound wire anomaly of the run's route ledger
 *                      (`SwarmRouteLedger.onAnomaly` -> `postWireFactLead`), anchored to its exact route.
 */
import type { MinimalSwarmRuntime } from './worker-loop.ts'
import {
  ROOT_ONLY_LEAD_AREA,
  UNANCHORED_LEAD,
  type LeadAnchor,
  type SwarmBoard,
} from './swarm-board.ts'
import { parseCanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { renderWireAnomaly, type WireAnomaly } from './swarm-route-ledger.ts'
import type { SwarmSessionRole } from './root-session.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'
import { runKovoBoardCommand } from './kovo-board-command.ts'
import type { SourceRouteSink } from './source-route-sink.ts'

export interface SourceLeadEmitterOptions {
  readonly rt: MinimalSwarmRuntime
  readonly board: SwarmBoard
  readonly workerId: string
  readonly area: string
  readonly role: SwarmSessionRole
  /** The run ledger's source-route sink (`kovo-board route`, `lead --at`, `fact --prelude`). */
  readonly ledger: { readonly sourceRoutes: SourceRouteSink }
}

/** One worker session's source-lead emitter (its board cursor is session-scoped; no per-run state outlives it). */
export class SourceLeadEmitter {
  private readonly o: SourceLeadEmitterOptions
  private cursor = 0
  private lastReply = ''

  constructor(o: SourceLeadEmitterOptions) {
    this.o = o
  }

  /** One `kovo-board` command on the run's board; a successful one persists the worker's new lead posts. */
  runBoardCommand(argv: readonly string[], stdin: string | undefined): CodingSwarmToolOutput {
    const { board, workerId, ledger } = this.o
    const out = runKovoBoardCommand(board, workerId, argv, stdin, ledger.sourceRoutes)
    if (out.exitCode === 0) this.persistOwnLeads()
    return out
  }

  /** Persist every lead this worker posted since the previous call, uncut (the board event is display-clipped). */
  private persistOwnLeads(): void {
    const { cursor, events } = this.o.board.readDeltaSince(this.cursor)
    this.cursor = cursor
    for (const e of events) {
      if (e.kind !== 'note' || e.audience !== 'lead' || e.workerId !== this.o.workerId) continue
      this.emit('board_lead', e.targetArea, e, this.o.board.uncutTextOf(e))
    }
  }

  /** A child's text-only reply (possibly its session's last word); a blank or repeated reply carries no new lead. */
  finalReply(text: string): void {
    if (this.o.role.kind !== 'child' || !text.trim() || text === this.lastReply) return
    this.lastReply = text
    this.emit('final_reply', null, UNANCHORED_LEAD, text)
  }

  private emit(
    source: 'board_lead' | 'final_reply',
    targetArea: string | null,
    { route, oracle }: LeadAnchor,
    text: string,
  ): void {
    const { rt, workerId, area, role } = this.o
    // Raw worker text: the persistence binding (`bindSwarmLeadPersistence`) redacts it, then encodes it as inert text.
    rt.kernel.postSourceLead({
      workerId,
      mode: role.kind,
      area,
      targetArea,
      route,
      oracle,
      text,
      source,
    })
  }
}

/** Who posts a wire-fact lead and where: the host id and the area its lead targets (the Root's whole-target area). */
export interface WireFactLeadSink {
  readonly rt: Pick<MinimalSwarmRuntime, 'kernel'>
  readonly board: SwarmBoard
  readonly workerId: string
  readonly area: string
  /** Names the handler file of a source-registered route. */
  readonly sources: Pick<SourceRouteSink, 'areaOfRoute'>
}

/**
 * One bound wire anomaly -> a host-authored board lead (anchored to its exact route, so only a confirmation of that
 * operation settles it) plus its durable `wire_fact` source lead. The ledger hands each anomaly over exactly once. A
 * browser `unexplored_template` is a coverage fact, not a wire differential: only the Root reads it, and dispatches it.
 * A route whose handler file is registered (`kovo-board route`) reaches only the workers on that code, never all of them.
 */
export function postWireFactLead(sink: WireFactLeadSink, a: WireAnomaly): void {
  const { rt, board, workerId, area, sources } = sink
  const text = renderWireAnomaly(a)
  const anchor = {
    route: parseCanonicalOperationKey(`${a.method} ${a.pathTemplate}`),
    oracle: null,
  }
  const targetArea =
    a.kind === 'unexplored_template'
      ? ROOT_ONLY_LEAD_AREA
      : (sources.areaOfRoute(anchor.route) ?? area)
  if (board.postLead(workerId, targetArea, text, anchor).kind === 'duplicate') return
  rt.kernel.postSourceLead({
    workerId,
    mode: 'host',
    area,
    targetArea,
    ...anchor,
    text,
    source: 'wire_fact',
  })
}
