/**
 * Pool picks, one asker at a time (PICK_TURN). Every post-job placement waiting for the same thing (`group`) stands in
 * one line, critical lane first, then oldest. When a lease is released, or the safety re-probe is due, only the head of
 * the line (the first one still without an answer) runs `pool-scheduler.mjs pick`:
 *   - refused: its decision is published and answers everyone behind it, who sleep again without a pick of their own;
 *   - placed: it leaves the line, and the next one probes at once (the release may have freed more than one slot).
 * The pool ledger stays the only authority: a published refusal never grants a slot, it only saves a pick that would
 * have been refused too. A newcomer's own first pick is unchanged.
 *
 * A waiter that can only use some nodes (a Neon review: the nodes signed in to AgY) stands in the same line by the same
 * order. Its refusal speaks for those nodes only: it answers waiters that asked for the same ones, and everyone else
 * passes it and probes. A refusal of every remote node answers it too.
 *
 * No lost wake-up: a refusal answers a release only when its journal position, taken BEFORE that pick, is past the
 * release. A waiter whose turn does not come within one more interval (a wedged head) probes for itself, and a dead
 * head is dropped from the line on read (`fileBoard`: boot-safe owner identity). When the line cannot be read or
 * written, every waiter probes for itself, as without it.
 *
 * Files: `<pool ledger dir>/pool-pick-line/<group>/<waiter>.json`, and the last refusal in `<group>/last-refusal` (of
 * named nodes: `last-refusal.<hash of the names>`).
 */
import { createHash, randomBytes } from 'node:crypto'
import { mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { readFileTextOrNull } from './file-lock.mts'
import { TICKET_PRIORITIES, type TicketPriority } from './merge-train-priority.mts'
import { admissionBoardDir, type BoardWaiter, fileBoard } from './pool-scheduler-priority.mts'
import {
  RELEASE_CHECK_MS,
  releaseCursor,
  type ReleaseMark,
  type WaitClock,
  type WakeReason,
} from './post-job-release-wake.mts'

type Env = Record<string, string | undefined>
type PickDecision = Record<string, unknown>

/** A pick that placed nothing: what it answered, for which lane, and the journal position and time it started at. */
interface Refusal {
  readonly offset: number
  readonly at: number
  readonly lane: TicketPriority
  readonly decision: PickDecision
}

export type PickTurn =
  | { readonly kind: 'probe'; readonly reason: WakeReason }
  | { readonly kind: 'answered'; readonly decision: PickDecision; readonly mark: ReleaseMark }
  /** The waiter needs no node any more. */
  | { readonly kind: 'settled' }

export interface PickLine {
  /**
   * Block until this waiter must probe, or another waiter's refusal answers for it. `ms`: the safety re-probe interval;
   * `stopAt`: the caller's own deadline, when it always probes for itself; `settled`: its work is done without a node.
   */
  next(since: ReleaseMark, ms: number, stopAt: number, settled: () => boolean): PickTurn
  /** This waiter's own pick among `nodes` ([] = every remote), started at `at` from `mark`, placed nothing. */
  refused(
    mark: ReleaseMark,
    at: number,
    decision: PickDecision | null,
    nodes: readonly string[],
  ): void
  /** Leave the line (placed, or gave up). */
  leave(): void
}

const laneRank = (lane: string): number => {
  const i = (TICKET_PRIORITIES as readonly string[]).indexOf(lane)
  return i === -1 ? TICKET_PRIORITIES.length : i
}
/** Line order of two waiters: critical lane first, then oldest. */
export const inLine = (a: BoardWaiter, b: BoardWaiter): number =>
  laneRank(a.priority) - laneRank(b.priority) ||
  a.since - b.since ||
  (a.owner < b.owner ? -1 : a.owner > b.owner ? 1 : 0)

const shortHash = (v: unknown): string =>
  createHash('sha256').update(JSON.stringify(v)).digest('hex').slice(0, 16)
const ANY_REMOTE: readonly string[] = []
const refusalFileOf = (nodes: readonly string[]): string =>
  nodes.length === 0 ? 'last-refusal' : `last-refusal.${shortHash([...nodes].sort())}`
/** The picks whose refusal also refuses a pick among `nodes`; one of every remote never looked at the dispatcher host. */
const coveredBy = (nodes: readonly string[]): readonly (readonly string[])[] =>
  nodes.length === 0 || nodes.includes('local') ? [nodes] : [nodes, ANY_REMOTE]

function readRefusal(file: string): Refusal | null {
  const text = readFileTextOrNull(file)
  return text === null ? null : (JSON.parse(text) as Refusal) // renamed into place: never torn
}

function writeRefusal(file: string, r: Refusal): void {
  const tmp = `${file}.${process.pid}.tmp`
  try {
    writeFileSync(tmp, JSON.stringify(r), { mode: 0o600 })
    renameSync(tmp, file)
  } finally {
    rmSync(tmp, { force: true })
  }
}

/** Join the line of `group`; null when the pool ledger is process-local (nobody to share with). */
export function joinPickLine(o: {
  readonly env: Env
  readonly group: readonly string[]
  readonly job: string
  readonly lane: TicketPriority
  readonly clock: WaitClock
  readonly say: (line: string) => void
}): PickLine | null {
  const { clock, lane } = o
  const boardDir = admissionBoardDir(o.env as NodeJS.ProcessEnv)
  if (boardDir === null) return null
  const dir = join(dirname(boardDir), 'pool-pick-line', shortHash(o.group))
  const board = fileBoard(dir)
  const owner = `${process.pid}.${randomBytes(4).toString('hex')}`
  let me: BoardWaiter = {
    owner,
    pid: process.pid,
    job: o.job,
    priority: lane,
    since: clock.now(),
    nodes: ANY_REMOTE,
  }
  /** Start of the last pick that answered this waiter (its own or another's). */
  let answeredAt = me.since
  let usable = true
  const guarded = <T,>(what: string, broken: T, fn: () => T): T => {
    if (!usable) return broken
    try {
      return fn()
    } catch (err) {
      usable = false
      const why = JSON.stringify(String((err as Error)?.message ?? err))
      o.say(`[kovo-dispatch] PICK_TURN_UNAVAILABLE job=${o.job} op=${what} error=${why}`)
      return broken
    }
  }
  guarded('join', undefined, () => board.put(owner, me))
  /**
   * A refusal that answers `w`: of its nodes, by an equal or more urgent lane, started after `releasedAt` (or, with none,
   * after this waiter's last answer).
   */
  const answer = (w: BoardWaiter, releasedAt: number | null, size: number): Refusal | null => {
    for (const nodes of coveredBy(w.nodes)) {
      const file = join(dir, refusalFileOf(nodes))
      const r = guarded('read-refusal', null, () => readRefusal(file))
      if (r === null || laneRank(r.lane) > laneRank(w.priority)) continue
      if (r.offset > size) continue // from before the journal rotated: says nothing about this one
      if (releasedAt === null ? r.at > answeredAt : r.offset >= releasedAt) return r
    }
    return null
  }
  /** Everyone ahead of this waiter has its answer. */
  const isTurn = (releasedAt: number | null, size: number): boolean =>
    guarded('read', true, () => {
      const line = [...board.list()].sort(inLine)
      const next = line.find(w => w.owner === owner || answer(w, releasedAt, size) === null)
      return next === undefined || next.owner === owner
    })
  return {
    next(since, ms, stopAt, settled) {
      const start = clock.now()
      if (since.path === null)
        return { kind: 'probe', reason: clock.wake(since, Math.min(ms, stopAt - start)) }
      const { path } = since
      const cursor = releaseCursor(path, since.offset)
      const dueAt = answeredAt + ms
      let turnSince: number | null = null
      for (;;) {
        if (settled()) return { kind: 'settled' }
        const now = clock.now()
        const { releasedAt, size } = cursor.look()
        const reason = releasedAt === null ? 'timeout' : 'release'
        if (now >= stopAt) return { kind: 'probe', reason }
        if (releasedAt !== null || now >= dueAt) {
          turnSince ??= now
          const turn = isTurn(releasedAt, size) // read first: what let it pass its like answers it below
          const r = answer(me, releasedAt, size)
          if (r !== null) {
            answeredAt = r.at
            return { kind: 'answered', decision: r.decision, mark: { path, offset: r.offset } }
          }
          if (turn || now - turnSince >= ms) return { kind: 'probe', reason }
        }
        clock.sleep(RELEASE_CHECK_MS)
      }
    },
    refused(mark, at, decision, nodes) {
      answeredAt = at
      if (refusalFileOf(nodes) !== refusalFileOf(me.nodes)) {
        me = { ...me, nodes }
        guarded('scope', undefined, () => board.put(owner, me))
      }
      if (decision?.action !== 'wait' || mark.path === null) return
      guarded('publish', undefined, () => {
        const refusalFile = join(dir, refusalFileOf(nodes))
        const last = readRefusal(refusalFile)
        const stale = last !== null && last.at >= at && last.offset >= mark.offset
        if (stale) return
        mkdirSync(dir, { recursive: true, mode: 0o700 })
        writeRefusal(refusalFile, { offset: mark.offset, at, lane, decision })
      })
    },
    leave: () => guarded('leave', undefined, () => board.drop(owner)),
  }
}
