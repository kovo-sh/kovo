/**
 * What the group on a Mac (mac-docker-group.mts) tells the runner of each suite (merge-docker-suite.mts): one file per suite
 * in a directory of the check. The runner waits for its file only while the group's process lives; a group that ended
 * without an answer, however it ended, leaves the suite to Linux.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { bootIdentity, ownerAlive } from './boot-safe-lock.mts'

export type MacAnswer =
  | { readonly kind: 'passed'; readonly node: string }
  | {
      readonly kind: 'failed' | 'timed_out'
      readonly node: string
      /** One line: the failing cases. */
      readonly why: string
      /** All it printed, each line marked as the Mac's words. */
      readonly output: string
    }
  /** The Mac has no result: the suite runs on Linux as if there were no Mac. */
  | { readonly kind: 'linux' }

const fileOf = (dir: string, suite: string) => join(dir, `${encodeURIComponent(suite)}.json`)

export const giveMacAnswer = (dir: string, suite: string, answer: MacAnswer): void =>
  writeFileAtomic(fileOf(dir, suite), JSON.stringify(answer))

const CELL = new Int32Array(new SharedArrayBuffer(4))
/** Between two looks, as the lane itself looks at its suites. */
const LOOK_MS = 100

/** Blocks until the group of process `pid` answers for `suite`, or is gone. */
export function awaitMacAnswer(dir: string, suite: string, pid: number): MacAnswer {
  const owner = bootIdentity(pid)
  for (;;) {
    const lives = ownerAlive(pid, owner) // before the look: its last answer is never missed
    const file = fileOf(dir, suite)
    if (existsSync(file)) return JSON.parse(readFileSync(file, 'utf8')) as MacAnswer
    if (!lives) return { kind: 'linux' }
    Atomics.wait(CELL, 0, 0, LOOK_MS)
  }
}
