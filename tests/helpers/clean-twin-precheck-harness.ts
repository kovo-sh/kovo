/**
 * Shared setup of the dispatcher pre-R3-05 pre-check suites (`tests/kernel-clean-twin-fuzzer-precheck*.test.ts`,
 * `tests/kernel-clean-twin-fuzzer-tp-precheck*.test.ts`): stub worktrees under the suite's scratch directory,
 * `cleanTwinFuzzPrecheck` run with real spawns and captured log lines, and the pre-check on this worktree with one lane's
 * real fuzzer (each real run has its own file).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  cleanTwinFuzzPrecheck,
  CLEAN_TWIN_FUZZER_REL,
  TP_INVARIANCE_FUZZER_REL,
} from '../../scripts/lib/kernel-clean-twin-precheck.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from '../../scripts/lib/merge-train-kernel-review.mts'
import { wallClock } from '../../scripts/lib/post-job-placement.mts'
import { spawnPoolScheduler } from '../../scripts/lib/post-job-remote-offload.mts'
import { smallRunEnv } from './small-fuzz-run.ts'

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
    baseEnv: NodeJS.ProcessEnv = process.env,
  ) => {
    const lines: string[] = []
    const env = { ...baseEnv, KOVO_STATE_DIR: stateDir }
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
  /**
   * The pre-check on this worktree, spawning the real fuzzer `real` with its production argv and options; the other
   * lane's launch is a process that passes at once. The fuzzer reads its corpus from `corpusDir` (`small-fuzz-run.ts`).
   * Asserts both lanes' argv, in order.
   */
  const runRealLane = (
    real: typeof CLEAN_TWIN_FUZZER_REL | typeof TP_INVARIANCE_FUZZER_REL,
    stateDir: string,
    corpusDir: string,
  ) => {
    const argvs: string[][] = []
    const fuzzed: { ms: number; stderr: string }[] = []
    const spawn = ((cmd: string, args: readonly string[], opts: object) => {
      argvs.push([...args])
      if (args[0] !== real) return spawnSync(cmd, ['-e', ''], opts)
      const started = performance.now()
      const r = spawnSync(cmd, args, opts)
      const ms = performance.now() - started
      fuzzed.push({ ms, stderr: String(r.stderr) })
      return r
    }) as typeof spawnSync
    const env = smallRunEnv(process.env, corpusDir)
    const { out, lines } = run(REPO, stateDir, spawn, KERNEL_REVIEW_CHILD_TIMEOUT_MS, env)
    assert.equal(out, null, JSON.stringify(out))
    assert.deepEqual(argvs, [[CLEAN_TWIN_FUZZER_REL, '--fast'], [TP_INVARIANCE_FUZZER_REL]])
    const [only, ...more] = fuzzed
    assert.ok(only !== undefined && more.length === 0, `${fuzzed.length} real fuzzer runs`)
    return { lines, ...only }
  }
  return { stubWorktree, run, runRealLane }
}
