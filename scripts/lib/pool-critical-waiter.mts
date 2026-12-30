/**
 * A critical pick's admission-board waiter (pool-scheduler-priority board): posted while the pick waits so non-critical
 * checks yield its candidate nodes, and taken down by its owner the moment it stops waiting. `pickWithLeases` posts /
 * drops per pick; a multi-pick owner (pre-enqueue placement / retry, a post-job capacity wait) holds `openCriticalWait`
 * across its picks and closes it in a `finally`, so a wait that falls through to a floor pick, times out or throws never
 * leaves a stale waiter behind. The board key is one per process + job, so two such waits of one process (concurrent
 * pre-enqueue shard retries) share one entry: it stays until the last of them ends.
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

/** One board object per location (null: process-local), so waits on the same board are counted together. */
const boards = new Map<string | null, WaiterBoard>()
/** The admission board picks share with run-batch: the ledger's file board, or a process-local one. */
export function priorityBoard(env: Env): WaiterBoard {
  const dir = admissionBoardDir(env)
  const board = boards.get(dir) ?? (dir === null ? memoryBoard() : fileBoard(dir))
  boards.set(dir, board)
  return board
}

/** The multi-pick waits this process has open, per board and board key; a key is removed with its last wait. */
const openWaits = new WeakMap<WaiterBoard, Map<string, number>>()
const openCount = (board: WaiterBoard, key: string): number => openWaits.get(board)?.get(key) ?? 0

/** Where a pick posted, as `pickWithLeases` resolves it: `board`, else the board of `env`. */
interface BoardRef {
  readonly board?: WaiterBoard
  readonly env?: Env
}
const boardOf = (at: BoardRef): WaiterBoard => at.board ?? priorityBoard(at.env ?? process.env)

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

/**
 * One pick's outcome on the board: a wait (re)posts the waiter on every candidate node; any other decision drops it,
 * unless another open wait of this process still stands behind the same entry.
 */
export function postCriticalWait(
  board: WaiterBoard,
  { job, ownerPid, decision, nodes, now }: PickOutcome,
): void {
  const key = criticalWaiterKey(ownerPid, job)
  if (decision.action !== 'wait') {
    if (openCount(board, key) <= 1) dropWaiter(board, job, ownerPid)
    return
  }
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
 * Open a wait of several picks of `job` by `ownerPid`. The returned `close` (call it once, in a `finally`) ends it: the
 * waiter its picks posted is dropped, unless another open wait of the same process and job still needs it.
 */
export function openCriticalWait(job: string, ownerPid: number, at: BoardRef = {}): () => void {
  const board = boardOf(at)
  const key = criticalWaiterKey(ownerPid, job)
  const waits = openWaits.get(board) ?? new Map<string, number>()
  openWaits.set(board, waits)
  waits.set(key, openCount(board, key) + 1)
  return () => {
    const left = openCount(board, key) - 1
    if (left > 0) return void waits.set(key, left)
    waits.delete(key)
    dropWaiter(board, job, ownerPid)
  }
}

/** After one pick of `job`: drop its waiter, unless an open wait (`openCriticalWait`) will pick again. */
export function dropUnheldCriticalWait(job: string, ownerPid: number, at: BoardRef = {}): void {
  const board = boardOf(at)
  if (openCount(board, criticalWaiterKey(ownerPid, job)) === 0) dropWaiter(board, job, ownerPid)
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
