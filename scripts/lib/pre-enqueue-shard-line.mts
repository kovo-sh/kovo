/**
 * The line of pre-queue checks that wait for one more shard node, oldest check first (critical lane ahead, the order of
 * `post-job-pick-turn`'s line of checks waiting for their first node). Every waiting check polls on its own clock, so
 * without an order a freed node went to whichever check happened to poll next.
 *
 * A check is posted on the nodes it still wants for as long as it wants them; a younger check leaves those nodes alone.
 * The line only orders: capacity is decided by the pool's lease transaction, a waiting check holds no lease, and merge
 * gates never read it. A dead check's entry is dropped on read (`fileBoard`), and when the line cannot be read or
 * written its check goes on without an order.
 *
 * A group of Docker suites that waits for a Mac stands here too, in its own lane (mac-docker-wait.mts): a landing's is
 * `critical`, so no check of another lane puts a test shard on that Mac.
 *
 * Files: `<pool ledger dir>/pool-shard-line/<check>.json`.
 */
import { randomBytes } from 'node:crypto'
import { dirname, join } from 'node:path'
import { inLine } from './post-job-pick-turn.mts'
import {
  admissionBoardDir,
  type BoardWaiter,
  fileBoard,
  memoryBoard,
  placementLane,
  type WaiterBoard,
} from './pool-scheduler-priority.mts'

export interface ShardLine {
  /** The rows of `nodes` no older check is waiting for. */
  open<N extends { readonly name: string }>(nodes: readonly N[]): N[]
  /** This check waits for a shard on any of `nodes` (none: it leaves the line). */
  wait(nodes: readonly string[]): void
  /** This check wants no more nodes. */
  leave(): void
}

/** The line shared through the pool ledger's directory (process-local when the ledger is). */
export function shardLineBoard(env: NodeJS.ProcessEnv): WaiterBoard {
  const dir = admissionBoardDir(env)
  return dir === null ? memoryBoard() : fileBoard(join(dirname(dir), 'pool-shard-line'))
}

/** One check's place in the line; its age counts from this call. */
export function joinShardLine(
  board: WaiterBoard,
  env: NodeJS.ProcessEnv,
  say: (line: string) => void,
): ShardLine {
  const owner = `${process.pid}.${randomBytes(4).toString('hex')}`
  const me: BoardWaiter = {
    owner,
    pid: process.pid,
    job: 'pre-enqueue-check',
    priority: placementLane(undefined, env),
    since: Date.now(),
    nodes: [],
  }
  const guarded = <T,>(op: string, broken: T, fn: () => T): T => {
    try {
      return fn()
    } catch (err) {
      say(`PRE_ENQUEUE_SHARD_LINE_UNAVAILABLE op=${op} (${String(err)})`)
      return broken
    }
  }
  const leave = () => guarded('leave', undefined, () => board.drop(owner))
  return {
    open: nodes => {
      const older = guarded('read', [], () =>
        board.list().filter(w => w.owner !== owner && inLine(w, me) < 0),
      )
      const wanted = new Set(older.flatMap(w => w.nodes))
      return nodes.filter(n => !wanted.has(n.name))
    },
    wait: nodes =>
      nodes.length ? guarded('wait', undefined, () => board.put(owner, { ...me, nodes })) : leave(),
    leave,
  }
}
