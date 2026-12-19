/**
 * A critical pick's admission-board waiter (pool-scheduler-priority board): posted while the pick waits so non-critical
 * checks yield its candidate nodes, and taken down by its owner the moment it stops waiting. `pickWithLeases` posts /
 * drops per pick; a multi-pick owner (pre-enqueue placement / retry) drops once in a `finally` via `dropCriticalWait`,
 * so a pick that falls through to a floor pick, times out or throws never leaves a stale waiter behind.
 * Board I/O failures are logged, never thrown (the board is advisory ordering only); dead owner pids are pruned by readers.
 */
import {
  admissionBoardDir,
  type BoardWaiter,
  criticalWaiterKey,
  fileBoard,
  memoryBoard,
  type WaiterBoard,
} from './pool-scheduler-priority.mts'

type Env = NodeJS.ProcessEnv
interface PickOutcome {
  readonly job: string
  readonly ownerPid: number
  readonly decision: { readonly action: string }
  readonly nodes: readonly { readonly name: string }[]
  readonly now: number
}

let processBoard: WaiterBoard | null = null
/** The admission board picks share with run-batch: the ledger's file board, or a process-local one. */
export function priorityBoard(env: Env): WaiterBoard {
  const dir = admissionBoardDir(env)
  return dir === null ? (processBoard ??= memoryBoard()) : fileBoard(dir)
}

/** Board waiters for one pick; an unreadable board is logged and yields nothing (advisory ordering only). */
export function boardWaiters(board: WaiterBoard, job: string): readonly BoardWaiter[] {
  try {
    return board.list()
  } catch (err) {
    process.stderr.write(
      `[pool-scheduler] POOL_PRIORITY_BOARD_UNREADABLE job=${job} (${(err as Error)?.message ?? err})\n`,
    )
    return []
  }
}

/** One pick's outcome on the board: a wait (re)posts the waiter on every candidate node; any other decision drops it. */
export function postCriticalWait(
  board: WaiterBoard,
  { job, ownerPid, decision, nodes, now }: PickOutcome,
): void {
  if (decision.action !== 'wait') return dropWaiter(board, job, ownerPid)
  const key = criticalWaiterKey(ownerPid, job)
  const entry: BoardWaiter = {
    owner: key,
    pid: ownerPid,
    job,
    priority: 'critical',
    since: now,
    nodes: nodes.map(n => n.name),
  }
  try {
    board.put(key, entry)
  } catch (err) {
    writeFailed(job, err)
  }
}

/**
 * Owner-scoped cleanup: drop the waiter `ownerPid` posted for `job` (a no-op when none is posted). `leaseOpts` mirrors
 * `pickWithLeases` (`board`, else the `env` board), so the drop always hits the board the picks posted on.
 */
export function dropCriticalWait(
  job: string,
  ownerPid: number,
  leaseOpts: { readonly board?: WaiterBoard; readonly env?: Env } = {},
): void {
  dropWaiter(leaseOpts.board ?? priorityBoard(leaseOpts.env ?? process.env), job, ownerPid)
}

function dropWaiter(board: WaiterBoard, job: string, ownerPid: number): void {
  try {
    board.drop(criticalWaiterKey(ownerPid, job))
  } catch (err) {
    writeFailed(job, err)
  }
}

function writeFailed(job: string, err: unknown): void {
  process.stderr.write(
    `[pool-scheduler] POOL_PRIORITY_BOARD_WRITE_FAILED job=${job} (${(err as Error)?.message ?? err})\n`,
  )
}
