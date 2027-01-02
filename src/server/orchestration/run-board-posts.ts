/**
 * Deterministic host posts to a run's durable board (`board_messages`): broker circuit blockers. Posts address
 * `@all`; the board tables, the operator / coordinator chat
 * and the engine's own in-run `SwarmBoard` are owned elsewhere.
 */
import type { BoardAuthorRole, BoardMessageKind } from '../../domain.ts'
import type { BoardMessageRow, Run, Store } from '../store.ts'

interface HostBoardPost {
  readonly authorHandle: string
  readonly authorRole: BoardAuthorRole
  readonly kind: BoardMessageKind
  readonly body: string
  readonly mentions: readonly string[]
  /** The origins a later scope revocation matches. */
  readonly sourceOrigins: readonly string[]
}

function boardHost(origin: string): string {
  try {
    return new URL(origin).hostname
  } catch {
    return origin
  }
}

export class RunBoardPoster {
  private readonly storage: Store

  constructor(storage: Store) {
    this.storage = storage
  }

  /** Board writes are advisory: a rejected post never breaks the run, but its refusal is recorded. */
  private post(run: Run, input: HostBoardPost): BoardMessageRow | null {
    try {
      const { sourceOrigins, ...message } = input
      // With no origin known, the field is left out and the store binds the post to every approved origin.
      return this.storage.postBoardMessage(run, {
        ...message,
        ...(sourceOrigins.length > 0 ? { sourceOrigins } : {}),
      })
    } catch (err) {
      console.warn(
        `[run-board] ${input.kind} post refused: ${err instanceof Error ? err.name : 'error'}`,
      )
      return null
    }
  }

  /** Deterministic @broker blocker for circuit-open / repeated 429 conditions. */
  postBrokerBlocker(run: Run, origin: string, status?: number): BoardMessageRow | null {
    const reason = status === 429 ? 'HTTP 429 rate limiting' : 'repeated 5xx/429 responses'
    return this.post(run, {
      authorHandle: 'broker',
      authorRole: 'system',
      kind: 'blocker',
      body: `Blocker · circuit open on ${boardHost(origin)} after ${reason}; further traffic to this origin is paused while healthy hosts continue.`,
      mentions: ['all'],
      sourceOrigins: [origin],
    })
  }
}
