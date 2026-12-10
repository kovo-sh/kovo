/**
 * Coding-swarm source leads -> the host's durable run board (`kernel.postSourceLead`) at emission time. Audit workers
 * hand off leads via `kovo-board lead` and their final text reply; both otherwise live only in the in-memory
 * `SwarmBoard` / worker summary, which `pool.dispose()` / `board.dispose()` clear at run shutdown.
 *
 *   - `board_lead`  -> the worker's OWN lead events read back from the run's one board after a successful
 *                      `kovo-board` command (incremental cursor: each lead persists exactly once; argv never re-parsed).
 *   - `final_reply` -> a child session's text-only final reply, persisted before its session ends (the Root's
 *                      replies never end its session, so it has none).
 */
import type { MinimalSwarmRuntime } from './worker-loop.ts'
import type { SwarmBoard } from './swarm-board.ts'
import type { SwarmSessionRole } from './root-session.ts'
import { assertNever } from './seam-contracts.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'
import { runKovoBoardCommand } from './worker-activity.ts'
import { encodeInertHtmlText } from '../../core/redact/redact-variants.ts'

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

  /** A child's final text reply (its session's last word); a blank reply carries no lead. */
  finalReply(text: string): void {
    if (this.o.role.kind !== 'child' || !text.trim()) return
    this.emit('final_reply', null, text)
  }

  private emit(
    source: 'board_lead' | 'final_reply',
    targetArea: string | null,
    text: string,
  ): void {
    const { rt, workerId, area, role } = this.o
    // Worker-authored strings may quote markup excerpts (`<form>`, `<script>`); encode them as inert text so the
    // durable board's raw-markup rejection never drops a lead, without loosening that rejection for other posts.
    rt.kernel.postSourceLead({
      workerId,
      mode: modeOf(role),
      area: encodeInertHtmlText(area),
      targetArea: targetArea === null ? null : encodeInertHtmlText(targetArea),
      text: encodeInertHtmlText(text),
      source,
    })
  }
}
