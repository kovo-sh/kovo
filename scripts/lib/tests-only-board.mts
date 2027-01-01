/**
 * The line of merge gates at the tests-only machines (tests-only-gate.mts), one entry per gate: the machines it still wants
 * (`nodes`, as on any board: a coding session yields to it), and when those it holds are predicted to come free (`frees`).
 * Another gate plans with that time (gate-shard-balance.mts) and judges its queue by it (tests-only-work.mts `coming`).
 *
 * The time is only a prediction. It proves nothing, reserves nothing and orders nobody: who gets the machine is decided
 * by the lease transaction, as ever. A machine without a published time, or with one of a dead process, or in an entry
 * that cannot be read, does not count.
 *
 * Files: `<pool ledger dir>/pool-tests-only-gates/<gate>.json`.
 */
import { randomBytes } from 'node:crypto'
import { dirname, join } from 'node:path'
import {
  admissionBoardDir,
  type BoardWaiter,
  fileBoard,
  memoryBoard,
  type WaiterBoard,
} from './pool-scheduler-priority.mts'
import type { Coming } from './tests-only-work.mts'

/** A machine a gate holds: its test slots there, and when it is predicted to give it back (epoch ms). */
export interface Free {
  readonly node: string
  readonly slots: number
  readonly at: number
}

interface GateEntry extends BoardWaiter {
  readonly frees: readonly Free[]
}

/** One gate's place on the board. Board faults are said, never thrown: the gate goes on. */
export interface GateLine {
  /** Whether this gate wants one more machine from now on. */
  waits(on: boolean): void
  /** The machines this gate holds now, all of them. */
  frees(held: readonly Free[]): void
  /** The machines other gates hold, outside `taken`. */
  coming(taken: readonly string[]): Coming[]
}

/** Pre-queue checks never read it. */
export function gatesBoard(env: NodeJS.ProcessEnv): WaiterBoard {
  const dir = admissionBoardDir(env)
  return dir === null ? memoryBoard() : fileBoard(join(dirname(dir), 'pool-tests-only-gates'))
}

/** What an entry publishes; an entry of another shape publishes nothing. */
function freesOf(entry: BoardWaiter): Free[] {
  const { frees } = entry as Partial<GateEntry>
  if (!Number.isInteger(entry.pid) || !Array.isArray(frees)) return []
  return (frees as readonly (Partial<Free> | null)[]).flatMap(f =>
    typeof f?.node === 'string' &&
    Number.isFinite(f.at) &&
    Number.isFinite(f.slots) &&
    (f.slots ?? 0) > 0
      ? [f as Free]
      : [],
  )
}

/** The line at the machines `nodes`. */
export function joinGateLine(
  board: WaiterBoard,
  nodes: readonly string[],
  say: (line: string) => void,
): GateLine {
  const owner = `${process.pid}.${randomBytes(4).toString('hex')}`
  let since: number | null = null
  let held: readonly Free[] = []
  let posted = false
  const said = new Set<string>()
  const guarded = <T,>(broken: T, fn: () => T): T => {
    try {
      return fn()
    } catch (err) {
      const why = String((err as Error)?.message ?? err).split('\n')[0]
      // Nobody sees this gate, or it sees nobody. The queue is judged all the time, so each fault is said once.
      if (!said.has(why)) say(`TESTS_ONLY_WAIT_UNAVAILABLE (${why})`)
      said.add(why)
      return broken
    }
  }
  const post = () =>
    guarded(undefined, () => {
      if (since === null && held.length === 0) {
        if (posted) board.drop(owner)
        posted = false
        return
      }
      const entry: GateEntry = {
        ...{ owner, pid: process.pid, job: 'merge-gate', priority: 'normal' },
        ...{ since: since ?? Date.now(), nodes: since === null ? [] : nodes, frees: held },
      }
      board.put(owner, entry)
      posted = true
    })
  return {
    waits(on) {
      if (on === (since !== null)) return
      since = on ? Date.now() : null
      post()
    },
    frees(now) {
      if (now.length === 0 && held.length === 0) return
      held = now
      post()
    },
    coming: taken =>
      guarded([], () => {
        const last = new Map<string, Free>()
        for (const entry of board.list())
          for (const f of entry?.owner === owner || !entry ? [] : freesOf(entry))
            if (nodes.includes(f.node) && !taken.includes(f.node))
              if (f.at > (last.get(f.node)?.at ?? -Infinity)) last.set(f.node, f)
        const now = Date.now()
        return [...last.values()].map(f => ({ slots: f.slots, inMs: Math.max(0, f.at - now) }))
      }),
  }
}
