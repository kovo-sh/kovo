/**
 * Read-only `SessionQuery` API of `kovo inspect` over one data dir: run summary, event timeline, unclipped worker
 * session turns, exchange lookup + cross-artifact joins, exchange differential, and counterfactual `why`.
 *
 * Every call opens its SQLite file read-only (no writes, no `-wal` / `-shm` creation, no mtime change) and closes it
 * before returning; nothing is cached between calls.
 */
import type { SessionId } from '../../shared/brands.ts'
import { parseSessionId } from '../core/ids/custody-ids.ts'
import {
  diffExchanges,
  joinsForExchange,
  joinToolCall,
  readScratchJoins,
  whyForRun,
} from './joins.ts'
import {
  readExchange,
  readOverlayCoverage,
  readRuns,
  readRunSummary,
  readTimeline,
  withRunDb,
} from './run-db.ts'
import { readSessionDb } from './session-db.ts'
import type {
  ExchangeDiff,
  ExchangeJoin,
  Lookup,
  OverlayCoverage,
  OverlayExpectations,
  RunListing,
  RunSummary,
  ScratchScope,
  SessionRead,
  SessionTurn,
  TimelineEvent,
  TimelineFilter,
  ToolCallJoin,
  TurnLookup,
  WhyFilter,
  WhyResult,
} from './types.ts'

export type * from './types.ts'
export { SessionDbUnreadableError } from './session-db.ts'

export interface SessionQuery {
  /** Every run of the data dir, newest first (`kovo inspect runs`, `/api/inspect/runs`). */
  runs(): RunListing[]
  summary(runId: string): Lookup<RunSummary>
  /** The run's events in insertion order, filtered in SQL (`kind`, exclusive `afterId`, first `limit`). */
  timeline(runId: string, filter: TimelineFilter): TimelineEvent[]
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
  /**
   * Counterfactual `why` over the run's kernel-input snapshots (`scripts/kovo-why.ts` semantics), restricted to the rows
   * `filter` selects BEFORE any counterfactual evaluation runs.
   */
  why(runId: string, filter: WhyFilter): WhyResult
  /**
   * Overlay targets and expected vulnerabilities matched over every exchange, lead, rejected snapshot and finding of the
   * run (no row window), plus every worker session turn when a vulnerability names source anchors.
   */
  overlayCoverage(runId: string, expected: OverlayExpectations): OverlayCoverage
}

export function createSessionQuery(dataDir: string): SessionQuery {
  const session = (sessionId: SessionId): SessionRead => readSessionDb(dataDir, sessionId)
  /** Turns of a recorded session id; an id no session file can be named by, or an absent file, has none. */
  const turnsOf = (rawSessionId: string): readonly SessionTurn[] => {
    const sessionId = parseSessionId(rawSessionId)
    const read = sessionId === null ? null : session(sessionId)
    return read?.kind === 'read' ? read.turns : []
  }
  return {
    runs: () => withRunDb(dataDir, readRuns),
    summary: runId => withRunDb(dataDir, db => readRunSummary(db, runId)),
    timeline: (runId, filter) => withRunDb(dataDir, db => readTimeline(db, runId, filter)),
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
    why: (runId, filter) => withRunDb(dataDir, db => whyForRun(db, runId, filter)),
    overlayCoverage: (runId, expected) =>
      withRunDb(dataDir, db => readOverlayCoverage(db, runId, expected, turnsOf)),
  }
}
