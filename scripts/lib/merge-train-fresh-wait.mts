/**
 * Long-lived merge-train ticket waits follow fresh merge-train code (the standing consumer's CONSUMER_CODE_STALE
 * restart, merge-train-code-freshness.mts, for in-process waiters that must not restart).
 *
 * A dispatcher (kovo-dispatch DAG waits via createDagMergeTrain, merge-train-land, repair-owned DAG nodes) can
 * sit in a ticket wait for hours. Every such wait runs through `followFreshMergeWait`: the loaded wait module
 * (merge-train-dag-wait.mts, which owns the poll / kick decision) is tagged with the merge-train code fingerprint
 * it was loaded under, and the wait loop calls `checkCode()` between polls (blob hashes, no spawn). When the
 * fingerprint moved it logs `WAITER_CODE_RELOADED <old> <new>`, re-imports the wait module cache-busted from the
 * fresh files and re-enters the SAME ticket wait (same branch / sha, same absolute deadline; the ticket's state
 * lives in the queue file, so nothing is lost). The sweep itself always runs fresh: the kick spawns
 * `merge-queue-daemon.mjs` as a child process.
 *
 * The generation is process-wide: the first wait that notices a change reloads, concurrent and later waits reuse
 * it. A fingerprint that cannot be read (tree mid-checkout) or a fresh module that fails to import is logged and
 * the wait keeps polling on its current module, retrying at the next poll.
 */
import * as loadedDagWait from './merge-train-dag-wait.mts'
import { mergeTrainCodeFingerprint } from './merge-train-code-freshness.mts'

export type DagWaitModule = typeof loadedDagWait

interface Generation {
  readonly fingerprint: string
  readonly impl: DagWaitModule
}

/** Thrown by `checkCode()` out of the wait loop; caught only by `followFreshMergeWait`. */
class WaiterCodeReload extends Error {
  readonly to: string
  constructor(from: string, to: string) {
    super(`merge-train wait code changed ${from} -> ${to}`)
    this.to = to
  }
}

export interface FreshWaitDeps {
  readonly fingerprint: () => string
  readonly load: (fingerprint: string) => Promise<DagWaitModule>
  readonly initial: Generation
}

/** One (re-)entry of a wait: the current module, the between-polls check and the time left to the deadline. */
export interface FreshWaitStep {
  readonly impl: DagWaitModule
  readonly checkCode: () => void
  readonly lockTimeoutMs: number
}

/** The caller's wait budget, clock and log sink. */
export interface FreshWaitContext {
  readonly lockTimeoutMs: number
  readonly now: () => number
  readonly say: (line: string) => void
}

const SHORT = 12

export type FollowFreshMergeWait = <O>(
  ctx: FreshWaitContext,
  run: (step: FreshWaitStep) => Promise<O>,
) => Promise<O>

/** A wait follower over `deps` (tests inject fingerprints / loads; production uses `followFreshMergeWait`). */
export function createFreshMergeWait(deps: FreshWaitDeps): FollowFreshMergeWait {
  let current = deps.initial
  /** Loads `to` as the current generation; false (logged) when the import fails. */
  const reload = async (to: string, say: (line: string) => void): Promise<boolean> => {
    if (current.fingerprint === to) return true // another wait already reloaded this generation
    const from = current.fingerprint
    let impl: DagWaitModule
    try {
      impl = await deps.load(to)
    } catch (err) {
      say(
        `[kovo-dispatch] merge-train: WAITER_CODE_RELOAD_FAILED ${from.slice(0, SHORT)} ` +
          `${to.slice(0, SHORT)} — ${(err as Error).message}; retrying next poll`,
      )
      return false
    }
    current = { fingerprint: to, impl }
    say(
      `[kovo-dispatch] merge-train: WAITER_CODE_RELOADED ${from.slice(0, SHORT)} ${to.slice(0, SHORT)}`,
    )
    return true
  }
  return async (ctx, run) => {
    const deadline = ctx.now() + ctx.lockTimeoutMs
    let first = true
    // After a failed reload the re-entered wait skips ONE check of that fingerprint, so it sleeps a full poll (and
    // re-checks its deadline) before retrying the import instead of re-throwing at once (hot loop).
    let deferTo: string | null = null
    for (;;) {
      const gen = current
      const checkCode = (): void => {
        let now: string
        try {
          now = deps.fingerprint()
        } catch (err) {
          ctx.say(
            `[kovo-dispatch] merge-train: waiter code fingerprint unreadable — ` +
              `${(err as Error).message}; rechecking next poll`,
          )
          return
        }
        if (now === deferTo) {
          deferTo = null
          return
        }
        if (now !== gen.fingerprint) throw new WaiterCodeReload(gen.fingerprint, now)
      }
      const lockTimeoutMs = first ? ctx.lockTimeoutMs : Math.max(0, deadline - ctx.now())
      first = false
      try {
        return await run({ impl: gen.impl, checkCode, lockTimeoutMs })
      } catch (err) {
        if (!(err instanceof WaiterCodeReload)) throw err
        if (!(await reload(err.to, ctx.say))) deferTo = err.to
      }
    }
  }
}

const DAG_WAIT_URL = new URL('./merge-train-dag-wait.mts', import.meta.url).href

/** Cache-busted import of the wait module as it is on disk now. */
export function importFreshDagWait(fingerprint: string): Promise<DagWaitModule> {
  return import(`${DAG_WAIT_URL}?code=${fingerprint}`) as Promise<DagWaitModule>
}

/** This process's follower: generation 0 is the statically loaded wait module under the load-time fingerprint. */
export const followFreshMergeWait: FollowFreshMergeWait = createFreshMergeWait({
  fingerprint: () => mergeTrainCodeFingerprint(),
  load: importFreshDagWait,
  initial: { fingerprint: mergeTrainCodeFingerprint(), impl: loadedDagWait },
})
