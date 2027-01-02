/**
 * A critical pick's admission-board waiter (pool-scheduler-priority board): posted while the pick waits so non-critical
 * checks yield its candidate nodes, and taken down by its owner the moment it stops waiting. `pickWithLeases` posts /
 * drops per pick; a multi-pick owner (pre-enqueue placement / retry, a post-job capacity wait) holds `openCriticalWait`
 * across its picks and closes it in a `finally`, so a wait that falls through to a floor pick, times out or throws never
 * leaves a stale waiter behind. The board key is one per process + job, so two such waits of one process (concurrent
 * pre-enqueue shard retries) share one entry: it stays until the last of them ends.
 * Board I/O failures are logged, never thrown (the board is advisory ordering only); dead owner pids are pruned by readers.
 *
 * `JobWait`: one job's wait for a machine, whatever its lane. The caller that retries makes it (`newJobWait`), hands it to
 * every pick (`waitArgs` to a `pool-scheduler.mjs pick` of its own process, `noteWaitAnswer` reads the reply) and ends it
 * (`endJobWait`) when it stops asking. It keeps the first refusal, which the `place` event turns into `queueWaitMs`. While
 * such a job has no machine its file stands on the board too, in the board's shape with `nodes: []`: it holds no node, so
 * no reader ever yields to it. Only the critical waiter above, which names its nodes, orders anything.
 */
import { randomBytes } from 'node:crypto'
import type { GatePriorityLane } from './gate-priority-lane.mts'
import {
  admissionBoardDir,
  type BoardWaiter,
  criticalWaiterKey,
  fileBoard,
  gatePickPriority,
  memoryBoard,
  placementLane,
  type WaiterBoard,
  yieldToCritical,
} from './pool-scheduler-priority.mts'

type Env = NodeJS.ProcessEnv
interface PickOutcome {
  readonly job: string
  readonly ownerPid: number
  readonly decision: { readonly action: string }
  readonly nodes: readonly { readonly name: string; readonly gateDisabled?: unknown }[]
  /** The first refusal of this wait. */
  readonly since: number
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
  /** The pick's lane, when not the one of `env`. */
  readonly priority?: string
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
 * The nodes of `nodes` a merge gate of `lane` may newly take, for its placements outside `pickWithLeases` (shards, headless
 * rescue): a speculative gate leaves those a landing's Docker suite waits for, and says so.
 */
export function openToGate<N extends { readonly name: string }>(
  lane: GatePriorityLane,
  nodes: readonly N[],
  at: BoardRef = {},
): N[] {
  const job = 'merge-gate'
  const names = nodes.map(n => n.name)
  const waiters = boardWaiters(boardOf(at), job)
  const contest = yieldToCritical(job, gatePickPriority(lane), names, waiters, process.pid)
  if (contest.kind === 'clear') return [...nodes]
  const held = [...contest.nodes].join(',')
  process.stderr.write(
    `[pool-scheduler] POOL_PRIORITY_YIELD job=${job} lane=${lane} nodes=${held} behind=${contest.by.job}:critical\n`,
  )
  return nodes.filter(n => !contest.nodes.has(n.name))
}

/**
 * One pick's outcome on the board: a wait (re)posts the waiter on every candidate node; any other decision drops it,
 * unless another open wait of this process still stands behind the same entry. A waiting check claims no `gateDisabled`
 * node, the last one it would take: coding sessions (half a core each) go on starting there while it waits for 8 cores.
 */
const CHECK = 'pre-enqueue-check'
export function postCriticalWait(
  board: WaiterBoard,
  { job, ownerPid, decision, nodes, since }: PickOutcome,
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
    since,
    nodes: nodes.filter(n => !(job === CHECK && n.gateDisabled === true)).map(n => n.name),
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

const WAIT_ASKS = ['first', 'more'] as const
export type WaitAsks = (typeof WAIT_ASKS)[number]

/** One job's wait for a machine across its picks (module doc). */
export interface JobWait {
  readonly id: string
  /** The job kind it waits as. */
  readonly job: string
  /** The process that lives as long as the job waits (the pick's lease pid). */
  readonly pid: number
  /** The job's file stands on the board while it waits; false: it runs already, or its caller keeps the board itself. */
  readonly stands: boolean
  /** What its events say it asks for: its `first` machine, or one `more` beside it; null: its maker cannot tell. */
  asks: WaitAsks | null
  /** The first refusal; null: not refused since it was last placed. */
  since: number | null
}

/** `asks` is named only where it does not follow from `stands`. */
export const newJobWait = (
  job: string,
  stands: boolean,
  asks: WaitAsks | null = stands ? 'first' : 'more',
): JobWait => ({
  id: `w-${process.pid}-${randomBytes(6).toString('hex')}`,
  job,
  pid: process.pid,
  stands,
  asks,
  since: null,
})

/** The id all picks of one job share, however many waits it has (`pick --job-id`, the events' `jobId`). */
export const newPoolJobId = (): string => `j-${process.pid}-${randomBytes(6).toString('hex')}`

const WAIT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
/** A job id another process handed over; undefined: none was. */
export function receivedPoolJobId(id: string | undefined): string | undefined {
  if (id !== undefined && !WAIT_ID_RE.test(id))
    throw new TypeError(`invalid job id ${JSON.stringify(id)}`)
  return id
}

/** A wait another process handed over (`--wait-id` / `--wait-since` / `--wait-asks`, the pool daemon's request body). */
export function receivedJobWait(o: {
  readonly id: unknown
  readonly since: unknown
  /** Absent: the caller did not say. */
  readonly asks?: unknown
  readonly job: string
  readonly pid: number
  readonly stands: boolean
}): JobWait {
  const { id, since = null, job, pid, stands } = o
  const asks = WAIT_ASKS.find(a => a === o.asks) ?? null
  if (asks === null && (o.asks ?? null) !== null)
    throw new TypeError(`wait asks must be ${WAIT_ASKS.join('|')} (got ${JSON.stringify(o.asks)})`)
  if (typeof id !== 'string' || !WAIT_ID_RE.test(id))
    throw new TypeError(`invalid wait id ${JSON.stringify(id)}`)
  if (since !== null && !(typeof since === 'number' && Number.isSafeInteger(since) && since > 0))
    throw new TypeError(`wait since must be epoch ms (got ${JSON.stringify(since)})`)
  return { id, job, pid, stands, asks, since }
}

/** The `pick` arguments that carry `wait` to the scheduler's process. */
export const waitArgs = (wait: JobWait): string[] => [
  '--wait-id',
  wait.id,
  ...(wait.since === null ? [] : ['--wait-since', String(wait.since)]),
  ...(wait.asks === null ? [] : ['--wait-asks', wait.asks]),
]

/** Keep what a pick of another process answered: placed ends the wait, anything else began it if nothing had. */
export function noteWaitAnswer(
  wait: JobWait,
  answer: { readonly action?: unknown; readonly waitSince?: unknown } | null | undefined,
): void {
  if (answer?.action === 'place') wait.since = null
  else wait.since ??= typeof answer?.waitSince === 'number' ? answer.waitSince : Date.now()
}

const jobWaitKey = (wait: JobWait): string => `wait-${wait.id}`

/** The file of a refused job on the board. */
export function standJobWait(wait: JobWait, at: BoardRef = {}): void {
  if (!wait.stands || wait.since === null) return
  const owner = jobWaitKey(wait)
  const { pid, job, since } = wait
  try {
    const priority = placementLane(at.priority, at.env ?? process.env)
    boardOf(at).put(owner, { owner, pid, job, priority, since, nodes: [] })
  } catch (err) {
    writeFailed(job, err)
  }
}

/** The job stopped asking (placed, gave up, threw): nothing of it stays on the board. */
export function endJobWait(wait: JobWait, at: BoardRef = {}): void {
  if (!wait.stands) return
  dropJobWait(wait, at)
  dropUnheldCriticalWait(wait.job, wait.pid, at)
}

function dropJobWait(wait: JobWait, at: BoardRef): void {
  try {
    boardOf(at).drop(jobWaitKey(wait))
  } catch (err) {
    writeFailed(wait.job, err)
  }
}

/** One pick's outcome for its job's file. A critical pick has its own waiter (`postCriticalWait`), and so no second one. */
export function postJobWait(wait: JobWait, action: string, at: BoardRef): void {
  if (!wait.stands || at.priority === 'critical') return
  if (action === 'wait') standJobWait(wait, at)
  else dropJobWait(wait, at)
}

function writeFailed(job: string, err: unknown): void {
  process.stderr.write(
    `[pool-scheduler] POOL_PRIORITY_BOARD_WRITE_FAILED job=${job} (${(err as Error)?.message ?? err})\n`,
  )
}
