/**
 * The per-run lists every wake pass reads for its liveness check, plus the runnable-run scan: each is compiled once per
 * repository and reused. An execution flushes queued exchange writes first (`flushBeforeStatement`), as a fresh
 * `prepare` on the store client does, so a reused statement reads exactly what a new one would.
 */
import { and, asc, desc, eq, sql } from 'drizzle-orm'
import * as tables from '../schema.ts'
import type { DbSession } from '../store-session.ts'

type Db = DbSession['db']
const runId = sql.placeholder('runId')

const prepareAssignments = (db: Db) =>
  db
    .select()
    .from(tables.assignments)
    .where(eq(tables.assignments.runId, runId))
    .orderBy(asc(tables.assignments.createdAt), asc(tables.assignments.title))
    .prepare()

const prepareGoalChainSteps = (db: Db) =>
  db
    .select()
    .from(tables.chainSteps)
    .where(
      and(
        eq(tables.chainSteps.runId, runId),
        eq(tables.chainSteps.goalRevision, sql.placeholder('goalRevision')),
      ),
    )
    .orderBy(asc(tables.chainSteps.seq), desc(tables.chainSteps.priority))
    .prepare()

const prepareBoardMembers = (db: Db) =>
  db
    .select()
    .from(tables.boardMembers)
    .where(eq(tables.boardMembers.runId, runId))
    .orderBy(asc(tables.boardMembers.createdAt), asc(tables.boardMembers.handle))
    .prepare()

const prepareApprovalRequests = (db: Db) =>
  db
    .select()
    .from(tables.approvalRequests)
    .where(eq(tables.approvalRequests.runId, runId))
    .orderBy(desc(tables.approvalRequests.createdAt))
    .prepare()

const prepareApprovalLeases = (db: Db) =>
  db
    .select()
    .from(tables.approvalLeases)
    .where(eq(tables.approvalLeases.runId, runId))
    .orderBy(desc(tables.approvalLeases.createdAt))
    .prepare()

const prepareRunningRuns = (db: Db) =>
  db
    .select()
    .from(tables.runs)
    .where(
      and(
        eq(tables.runs.workspaceId, sql.placeholder('workspaceId')),
        eq(tables.runs.status, 'running'),
      ),
    )
    .orderBy(asc(tables.runs.createdAt))
    .prepare()

/** `prepare`'s statement, compiled on first use; every access is one execution, ordered after queued writes. */
function reused<T>(session: DbSession, prepare: (db: Db) => T): () => T {
  let statement: T | undefined
  return () => {
    statement ??= prepare(session.db)
    session.flushBeforeStatement()
    return statement
  }
}

export const runListStatements = (session: DbSession) => ({
  assignments: reused(session, prepareAssignments),
  goalChainSteps: reused(session, prepareGoalChainSteps),
  boardMembers: reused(session, prepareBoardMembers),
  approvalRequests: reused(session, prepareApprovalRequests),
  approvalLeases: reused(session, prepareApprovalLeases),
  runningRuns: reused(session, prepareRunningRuns),
})
