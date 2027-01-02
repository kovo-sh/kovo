/**
 * How long the work of a pre-queue check waits for a tests-only machine before Linux may take it.
 *
 * Each piece of work that such a machine may run (the plan, the checks step, the queue of test files, the files of a lost
 * shard) has a turn. A turn counts from the moment its work is ready; `taken` stops it, and work that comes back unproven
 * is `ready` again. When it has counted MAC_WAIT_MS, the check asks for a Linux worker (`wanted`), and once a worker is
 * there it takes the work (`linux` aborts). Until then the machines keep being asked. When no machine can take the work
 * soon (`overdue`: offline, refused for a reason that does not pass, or older checks wait for every one), nothing is
 * waited for: the worker is asked for at once, and the machines keep being asked until it comes.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { BATCH_POLL_MS } from './gate-batch-dispatch.mts'
import { SCAN_RUNNING_REASON } from './pool-headroom-limits.mts'
import type { CiRefusal } from './tests-only-trust.mts'

/**
 * Decided by the operator on 2026-12-31: the tests-only machines are fast, and only Linux workers can run coding jobs, so
 * a pre-queue check waits up to a minute for a machine. Measured that day: with all four busy, one was free after 18
 * seconds (median), always within 60. Merge gates do not wait.
 */
export const MAC_WAIT_MS = 60_000

export interface MacTurn {
  /** Aborts when Linux takes the work, or the check is over. */
  readonly linux: AbortSignal
  /** Settles when `linux` aborts. */
  readonly given: Promise<void>
  /** The work waits for a machine from now on. */
  ready(): void
  /** A machine runs it. */
  taken(): void
  /** No machine can take it soon: Linux may have it now. */
  overdue(): void
}

interface Turn {
  readonly what: string
  readonly queued: (() => boolean) | null
  readonly given: AbortController
  since: number | null
  due: boolean
}

export function macWait(o: {
  /** Ask for a Linux worker, for the reason given. */
  readonly wanted: (why: string) => void
  /** Settles when the worker is there. */
  readonly worker: Promise<unknown>
  readonly stopped: AbortSignal
}) {
  const turns: Turn[] = []
  let here = false
  void o.worker.then(() => void (here = true))
  let waitedMs = 0
  let last = performance.now()
  const tick = () => {
    const now = performance.now()
    // The queue is no wait of its own: machines work on it meanwhile.
    if (turns.some(t => t.since !== null && !t.due && t.queued === null)) waitedMs += now - last
    last = now
    for (const t of turns) {
      if (t.since === null || t.given.signal.aborted) continue
      t.due ||= now - t.since >= MAC_WAIT_MS
      if (!t.due || t.queued?.() === false) continue
      o.wanted(t.what)
      if (here) t.given.abort()
    }
  }
  const timer = setInterval(tick, BATCH_POLL_MS)
  o.stopped.addEventListener('abort', () => {
    clearInterval(timer)
    for (const t of turns) t.given.abort()
  })
  return {
    /** The turn of `what`; `queued`: it is a queue that machines already work on, and whether files are left in it. */
    turn(what: string, queued: (() => boolean) | null = null): MacTurn {
      const t: Turn = { what, queued, given: new AbortController(), since: null, due: false }
      turns.push(t)
      const given = new Promise<void>(resolve =>
        t.given.signal.addEventListener('abort', () => resolve(), { once: true }),
      )
      if (o.stopped.aborted) t.given.abort()
      return {
        linux: t.given.signal,
        given,
        ready: () => void Object.assign(t, { since: performance.now(), due: false }),
        taken: () => void Object.assign(t, { since: null, due: false }),
        overdue: () => void (t.due = true),
      }
    },
    /** How long the check had work that waited for a machine, up to MAC_WAIT_MS for each wait. */
    waitedMs: (): number => Math.round(waitedMs),
  }
}

/** One leased pick; `busy`: no machine has room now; `none`: none of them will have any soon. */
export type MacPick<P> = P | 'busy' | 'none'

export interface MacPlaces<P, N> {
  readonly pick: (nodes: readonly N[]) => Promise<MacPick<P>>
  readonly release: (pick: P) => Promise<void>
  readonly pollMs: number
}

/** The first of `nodes` with room for the work of `turn`, its lease held; null: Linux takes the work. */
export async function takeMac<P extends object, N>(
  turn: MacTurn,
  nodes: readonly N[],
  at: MacPlaces<P, N>,
): Promise<P | null> {
  turn.ready()
  while (!turn.linux.aborted) {
    const got = await at.pick(nodes)
    if (typeof got === 'object') {
      if (turn.linux.aborted) await at.release(got)
      else {
        turn.taken()
        return got
      }
    } else {
      if (got === 'none') turn.overdue()
      await delay(at.pollMs, undefined, { signal: turn.linux }).catch((err: unknown) => {
        if (!turn.linux.aborted) throw err
      })
    }
  }
  return null
}

const CI_BUSY: CiRefusal = 'ci_busy'
/** Whether a probed machine that `refusal` (pool-headroom `admissionRefusal`) keeps out may have room within the wait. */
export const refusalPasses = (row: object, refusal: string | null): boolean =>
  refusal === null ||
  refusal === SCAN_RUNNING_REASON ||
  ('offlineReason' in row && row.offlineReason === CI_BUSY)

/** The time Linux workers were leased for one check, runs that still go on included. */
export function leaseClock() {
  const open = new Set<number>()
  let over = 0
  return {
    async during<T>(run: () => Promise<T>): Promise<T> {
      const since = performance.now()
      open.add(since)
      try {
        return await run()
      } finally {
        open.delete(since)
        over += performance.now() - since
      }
    },
    ms: (): number =>
      Math.round([...open].reduce((sum, since) => sum + performance.now() - since, over)),
  }
}
