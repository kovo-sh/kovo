/**
 * When a waiter for a tests-only machine looks again: once the lease ledger shows one without a lease that had none to
 * give at the last look, or when the waiter's own timer ends. Used by the merge gate (tests-only-gate.mts), the pre-queue
 * check (pre-enqueue-shard-run.mts `attach`) and the coding session (session-tests-broker.mts `placeOne`).
 *
 * It only ends a wait. Who gets the machine is decided where it always was: the boards order the waiters, and the lease
 * transaction takes one of them. A machine that is free and refused wakes its waiter again only after its next lease has
 * ended (`freeNodeMarks`), so a refusal never loops. What the ledger does not show (a machine that comes back online, load
 * that falls, an older waiter that leaves) is left to the timer, and so is everything when the ledger cannot be read or
 * watched, which is said once.
 *
 * An idle waiter holds one file watch and no timer of its own. The ledger is read without its lock, on its changes only.
 */
import { existsSync } from 'node:fs'
import { dirname } from 'node:path'
import { openPathWake } from './path-wake.mts'
import { freeNodeMarks, leasesDisabled, leasesPath } from './pool-leases.mjs'

export interface MachineWake {
  /** The waiter looks now: the machines that are free at this moment do not end its next wait. */
  looks(): void
  /**
   * Until a machine is free that was not at the last look (`free`), or `due` settles. Its return counts as a look.
   * After `free`, `due` still runs: hand it in again, so that early looks never put off the timed one.
   */
  wait(due: Promise<unknown>): Promise<'free' | 'due'>
  close(): void
}

/** The longest delay a timer takes: the watch itself never times out. */
const TIMER_MAX_MS = 2 ** 31 - 1

export function openMachineWake(o: {
  /** The tests-only machines this waiter may get. */
  readonly nodes: readonly string[]
  readonly env: NodeJS.ProcessEnv
  readonly say: (line: string) => void
}): MachineWake {
  if (o.nodes.length === 0 || leasesDisabled(o.env))
    return { looks: () => {}, wait: due => due.then(() => 'due'), close: () => {} }
  let said = false
  const unavailable = (why: string) => {
    if (!said) o.say(`TESTS_ONLY_WAKE_UNAVAILABLE (${why}); the timer goes on`)
    said = true
  }
  const marks = (): readonly string[] | null => {
    try {
      return freeNodeMarks(o.nodes, { env: o.env })
    } catch (err) {
      unavailable(String((err as Error)?.message ?? err))
      return null
    }
  }
  const ledger = leasesPath(o.env)
  if (!existsSync(dirname(ledger))) unavailable(`no directory ${dirname(ledger)}`)
  const changes = openPathWake([ledger], (dir, why) => unavailable(`cannot watch ${dir}: ${why}`))
  let seen: readonly string[] = []
  const looks = () => void (seen = marks() ?? seen)
  return {
    looks,
    async wait(due) {
      const over = new AbortController()
      const freed = async (): Promise<'free' | 'due'> => {
        await null // a timer that has ended already goes first
        while (!over.signal.aborted) {
          if (marks()?.some(m => !seen.includes(m))) return 'free'
          await changes.wait(TIMER_MAX_MS, over.signal)
        }
        return 'due'
      }
      try {
        return await Promise.race([due.then(() => 'due' as const), freed()])
      } finally {
        over.abort()
        looks()
      }
    },
    close: () => changes.close(),
  }
}
