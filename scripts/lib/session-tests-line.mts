/**
 * The line of session test requests that wait for a tests-only machine (session-tests-broker.mts). Ordinary requests ask
 * for a machine whenever none of the gates and checks does, as if there were no line. A planted-fault request stands behind
 * every ordinary one and behind the fault requests that came before it.
 *
 * The dispatcher posts a request as it starts the process that serves it, so the order is the one in which they came. That
 * process leaves the line once it has a machine or ends; a row of a dead process is dropped on read (`fileBoard`). The line
 * only orders: the machine itself is given out by the pool's lease transaction.
 *
 * Files: `<pool ledger dir>/pool-session-tests/<request id>.json`.
 */
import { dirname, join } from 'node:path'
import {
  admissionBoardDir,
  type BoardWaiter,
  fileBoard,
  memoryBoard,
  type WaiterBoard,
} from './pool-scheduler-priority.mts'
import type { SessionTestsRequest } from './session-tests-run.mts'

const JOBS = { tests: 'session-tests', fault: 'session-fault-tests' } as const

function lineBoard(env: NodeJS.ProcessEnv): WaiterBoard {
  const dir = admissionBoardDir(env)
  return dir === null ? memoryBoard() : fileBoard(join(dirname(dir), 'pool-session-tests'))
}

/** Post `request`, served by the process `pid`, at the end of the line. `since` orders it among its kind. */
export function joinSessionLine(
  env: NodeJS.ProcessEnv,
  request: SessionTestsRequest,
  at: { readonly pid: number; readonly since: number },
): void {
  const { id, kind } = request
  lineBoard(env).put(id, { ...at, owner: id, job: JOBS[kind], priority: 'low', nodes: [] })
}

export interface SessionLine {
  /** Somebody in the line gets a machine before this request. */
  behind(): boolean
  /** An ordinary request waits that goes before this one: between two batches it gets the machine. */
  yields(): boolean
  leave(): void
}

export function sessionLine(env: NodeJS.ProcessEnv, request: SessionTestsRequest): SessionLine {
  const board = lineBoard(env)
  const leave = () => board.drop(request.id)
  if (request.kind !== 'fault') return { behind: () => false, yields: () => false, leave }
  const isOrdinary = (w: BoardWaiter) => w.job === JOBS.tests
  const since = board.list().find(w => w.owner === request.id)?.since ?? Number.POSITIVE_INFINITY
  return {
    behind: () =>
      board.list().some(w => w.owner !== request.id && (isOrdinary(w) || w.since < since)),
    yields: () => board.list().some(isOrdinary),
    leave,
  }
}
