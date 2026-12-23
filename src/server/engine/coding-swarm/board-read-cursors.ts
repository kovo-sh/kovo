/**
 * How far each session has READ the run's one `SwarmBoard`: the board seq its latest served LLM turn had in context
 * (never merely delivered: an event appended to a session that got no further turn was read by no one). The Root's
 * cursor decides which board events still wake its `wait_for_workers`; a child's decides which `message_worker` notes
 * its report lists as undelivered.
 */
import type { SwarmBoard } from './swarm-board.ts'

/** One board's per-session read cursors (run-scoped: cleared with the board). */
export class BoardReadCursors {
  private readonly cursors = new Map<string, number>()

  /** `sessionId`'s provider just served a turn whose context held every event it may see up to `seq`. */
  acknowledge(sessionId: string, seq: number): void {
    this.cursors.set(sessionId, Math.max(seq, this.of(sessionId)))
  }

  /** The newest seq `sessionId` has read (`0`: no turn served yet). */
  of(sessionId: string): number {
    return this.cursors.get(sessionId) ?? 0
  }

  clear(): void {
    this.cursors.clear()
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
