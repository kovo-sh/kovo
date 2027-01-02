/**
 * How far each session has READ the run's one `SwarmBoard`: the board seq its latest served LLM turn had in context
 * (never merely delivered: an event appended to a session that got no further turn was read by no one). The Root's
 * cursor decides which board events still wake it from a park; a child's decides which `message_worker` notes
 * its report lists as undelivered.
 */
import type { SwarmBoard } from './swarm-board.ts'

/** One board's per-session read cursors (run-scoped: cleared with the board). */
export class BoardReadCursors {
  private readonly cursors = new Map<string, number>()
  /** How many of the run's policy-sealed footholds (`BoardLeadLifecycle.sealedFootholds`) each conversation was shown. */
  private readonly footholds = new Map<string, number>()

  /** `sessionId`'s provider just served a turn whose context held every event it may see up to `seq`. */
  acknowledge(sessionId: string, seq: number): void {
    this.cursors.set(sessionId, Math.max(seq, this.of(sessionId)))
  }

  /** The newest seq `sessionId` has read (`0`: no turn served yet). */
  of(sessionId: string): number {
    return this.cursors.get(sessionId) ?? 0
  }

  /** `sessionId`'s conversation holds the line that names the run's first `count` sealed footholds: no board event does. */
  showFootholds(sessionId: string, count: number): void {
    this.footholds.set(sessionId, count)
  }

  footholdsShownTo(sessionId: string): number {
    return this.footholds.get(sessionId) ?? 0
  }

  /** `sessionId` continues in a fresh conversation, which holds no such line yet. */
  forgetFootholds(sessionId: string): void {
    this.footholds.delete(sessionId)
  }

  clear(): void {
    this.cursors.clear()
    this.footholds.clear()
  }
}

/** Seqs of the `message_worker` notes addressed to `workerId` past `cursor`, in board order. */
export function messagesPast(
  board: Pick<SwarmBoard, 'readDeltaSince'>,
  workerId: string,
  cursor: number,
): number[] {
  return board
    .readDeltaSince(cursor)
    .events.filter(e => e.kind === 'note' && e.audience === 'worker' && e.toWorkerId === workerId)
    .map(e => e.seq)
}
