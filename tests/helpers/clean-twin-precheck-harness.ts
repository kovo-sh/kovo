/**
 * Shared setup of the dispatcher pre-R3-05 pre-check suites (`tests/kernel-clean-twin-fuzzer-precheck.test.ts`,
 * `tests/kernel-clean-twin-fuzzer-tp-precheck.test.ts`): stub worktrees under the suite's scratch directory and
 * `cleanTwinFuzzPrecheck` run with real spawns and captured log lines.
 */
import { spawnSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  cleanTwinFuzzPrecheck,
  CLEAN_TWIN_FUZZER_REL,
} from '../../scripts/lib/kernel-clean-twin-precheck.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from '../../scripts/lib/merge-train-kernel-review.mts'
import { wallClock } from '../../scripts/lib/post-job-placement.mts'
import { spawnPoolScheduler } from '../../scripts/lib/post-job-remote-offload.mts'

export const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..')

export function cleanTwinPrecheckHarness(scratch: string) {
  const job = (localWorktree: string) => ({
    stream: 'fuzz-stream',
    branch: 'agents/fuzz',
    localWorktree,
  })
  const stubWorktree = (name: string, body: string): string => {
    const wt = join(scratch, name)
    mkdirSync(join(wt, 'scripts'), { recursive: true })
    writeFileSync(join(wt, CLEAN_TWIN_FUZZER_REL), body)
    return wt
  }
  const run = (
    wt: string,
    stateDir: string,
    spawn: typeof spawnSync = spawnSync,
    timeoutMs: number = KERNEL_REVIEW_CHILD_TIMEOUT_MS,
  ) => {
    const lines: string[] = []
    const env = { ...process.env, KOVO_STATE_DIR: stateDir }
    const out = cleanTwinFuzzPrecheck(job(wt), {
      say: l => lines.push(l),
      spawnSync: spawn,
      env,
      head: () => 'a'.repeat(40),
      scheduler: spawnPoolScheduler,
      clock: wallClock,
      timeoutMs,
    })
    return { out, lines }
  }
  return { stubWorktree, run }
}
