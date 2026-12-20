/**
 * Read-only `SessionQuery` API of `kovo inspect` over one data dir: run summary, event timeline, unclipped worker
 * session turns, exchange lookup + cross-artifact joins, exchange differential, and counterfactual `why`.
 *
 * Every call opens its SQLite file read-only (no writes, no `-wal` / `-shm` creation, no mtime change) and closes it
 * before returning; nothing is cached between calls.
 */
import type { SessionId } from '../../shared/brands.ts'
import {
  diffExchanges,
  joinsForExchange,
  joinToolCall,
  readScratchJoins,
  whyForRun,
} from './joins.ts'
import { readExchange, readRunSummary, readTimeline, withRunDb } from './run-db.ts'
import { readSessionDb } from './session-db.ts'
import type {
  ExchangeDiff,
  ExchangeJoin,
  Lookup,
  RunSummary,
  ScratchScope,
  SessionRead,
  TimelineEvent,
  ToolCallJoin,
  TurnLookup,
  WhyResult,
} from './types.ts'

export type * from './types.ts'
export { SessionDbUnreadableError } from './session-db.ts'

export interface SessionQuery {
  summary(runId: string): Lookup<RunSummary>
  timeline(runId: string): TimelineEvent[]
  /** Every turn of one worker session, unclipped. */
  session(sessionId: SessionId): SessionRead
  /** Turn `turn` (1-based, commit order) of one worker session. */
  turn(sessionId: SessionId, turn: number): TurnLookup
  /**
   * One tool call joined to its turn, the explore rounds its `r<N>.call.json` sidecars attribute to it, and the browser
   * visits sharing an exchange id with those rounds (`kovo inspect tool-call`, `/api/inspect/sessions/:id/tool-calls/:id`).
   */
  toolCall(sessionId: SessionId, scratch: ScratchScope, toolCallId: string): ToolCallJoin
  /** One exchange row joined to the explore rounds / browser visits citing it. */
  exchange(runId: string, exchangeId: string, scratch: ScratchScope): ExchangeJoin
  /** Field-level differential `a` -> `b`; `not_found` names the first id that does not resolve. */
  diff(runId: string, a: string, b: string): Lookup<ExchangeDiff>
  /** Counterfactual `why` over the run's kernel-input snapshots (`scripts/kovo-why.ts` semantics). */
  why(runId: string): WhyResult
}

export function createSessionQuery(dataDir: string): SessionQuery {
  const session = (sessionId: SessionId): SessionRead => readSessionDb(dataDir, sessionId)
  return {
    summary: runId => withRunDb(dataDir, db => readRunSummary(db, runId)),
    timeline: runId => withRunDb(dataDir, db => readTimeline(db, runId)),
    session,
    turn(sessionId, turn) {
      const read = session(sessionId)
      if (read.kind === 'absent') return { kind: 'session_absent', path: read.path }
      const found = read.turns.find(t => t.turn === turn)
      return found === undefined
        ? { kind: 'not_found', id: String(turn) }
        : { kind: 'found', value: found }
    },
    toolCall: (sessionId, scratch, toolCallId) =>
      joinToolCall(session(sessionId), readScratchJoins(scratch), toolCallId),
    exchange(runId, exchangeId, scratch) {
      const record = withRunDb(dataDir, db => readExchange(db, runId, exchangeId))
      return { record, ...joinsForExchange(readScratchJoins(scratch), exchangeId) }
    },
    diff: (runId, a, b) =>
      withRunDb(dataDir, db => {
        const ra = readExchange(db, runId, a)
        if (ra.kind === 'not_found') return ra
        const rb = readExchange(db, runId, b)
        return rb.kind === 'not_found'
          ? rb
          : { kind: 'found', value: diffExchanges(ra.value, rb.value) }
      }),
    why: runId => withRunDb(dataDir, db => whyForRun(db, runId)),
  }
}
