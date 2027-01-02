/**
 * Read-only `SessionQuery` API over one data dir: unclipped worker session turns, exchange lookup + cross-artifact joins,
 * exchange differential, and counterfactual `why`.
 *
 * Every call opens its SQLite file read-only (no writes, no `-wal` / `-shm` creation, no mtime change) and closes it
 * before returning; nothing is cached between calls.
 */
import type { SessionId } from '../../shared/brands.ts'
import { mapResult, type Result } from '../core/fx/result.ts'
import {
  diffExchanges,
  joinsForExchange,
  joinToolCall,
  readScratchJoins,
  whyForRun,
} from './joins.ts'
import { readExchange, withRunDb } from './run-db.ts'
import {
  readSessionDb,
  readSessionTurns,
  type SessionDbUnreadable,
  type SessionTurnRef,
} from './session-db.ts'
import type {
  ExchangeDiff,
  ExchangeJoin,
  Lookup,
  ScratchScope,
  SessionRead,
  ToolCallJoin,
  WhyFilter,
  WhyResult,
} from './types.ts'

export type * from './types.ts'

export interface SessionQuery {
  /** Every turn of one worker session, unclipped. */
  session(sessionId: SessionId): Result<SessionRead, SessionDbUnreadable>
  /** The rows of each named turn, unclipped and in the order asked for, from one pass over the transcript. */
  turns(
    sessionId: SessionId,
    refs: readonly SessionTurnRef[],
  ): Result<SessionRead[], SessionDbUnreadable>
  /**
   * One tool call joined to its turn, the explore rounds its `r<N>.call.json` sidecars attribute to it, and the browser
   * visits sharing an exchange id with those rounds.
   */
  toolCall(
    sessionId: SessionId,
    scratch: ScratchScope,
    toolCallId: string,
  ): Result<ToolCallJoin, SessionDbUnreadable>
  /** One exchange row joined to the explore rounds / browser visits citing it. */
  exchange(runId: string, exchangeId: string, scratch: ScratchScope): ExchangeJoin
  /** Field-level differential `a` -> `b`; `not_found` names the first id that does not resolve. */
  diff(runId: string, a: string, b: string): Lookup<ExchangeDiff>
  /**
   * Counterfactual `why` over the run's kernel-input snapshots (`scripts/kovo-why.ts` semantics), restricted to the rows
   * `filter` selects BEFORE any counterfactual evaluation runs.
   */
  why(runId: string, filter: WhyFilter): WhyResult
}

export function createSessionQuery(dataDir: string): SessionQuery {
  return {
    session: sessionId => readSessionDb(dataDir, sessionId),
    turns: (sessionId, refs) => readSessionTurns(dataDir, sessionId, refs),
    toolCall: (sessionId, scratch, toolCallId) =>
      mapResult(readSessionDb(dataDir, sessionId), session =>
        joinToolCall(session, readScratchJoins(scratch), toolCallId),
      ),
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
    why: (runId, filter) => withRunDb(dataDir, db => whyForRun(db, runId, filter)),
  }
}
