/**
 * Clean-twin pre-check placement outcomes (`scripts/lib/kernel-clean-twin-precheck.mts`, `local` disabled):
 *  - a pool saturated until the capacity wait is spent throws KernelCheckUnplacedError, which
 *    `settleKernelCheckUnplaced` turns into the infra fault `kernel-check-unplaced` (never a review verdict);
 *  - a routing miss (`no_eligible_node`) still fails closed in place: `{ detail, rejection: null }`.
 * Real git + the real offload router; only the pool-scheduler wire and the wait clock are injected.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import {
  KERNEL_CHECK_UNPLACED,
  KernelCheckUnplacedError,
  settleKernelCheckUnplaced,
} from '../scripts/lib/kernel-check-offload.mts'
import {
  CLEAN_TWIN_FUZZER_REL,
  cleanTwinFuzzPrecheck,
} from '../scripts/lib/kernel-clean-twin-precheck.mts'
import type { WaitClock } from '../scripts/lib/post-job-placement.mts'
import type { SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const scratch = (): string => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-ctwin-unplaced-')))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

/** This checkout's object store holds POOL_REPO_GENESIS: an alternate to it makes the fixture pool-served. */
const POOL_OBJECTS = join(
  git(process.cwd(), 'rev-parse', '--path-format=absolute', '--git-common-dir'),
  'objects',
)

/** A clean committed worktree carrying a (never-run) fuzzer script. */
function worktree(): string {
  const wt = join(scratch(), 'wt')
  git(scratch(), 'init', '-q', '-b', 'main', wt)
  writeFileSync(join(wt, '.git/objects/info/alternates'), `${POOL_OBJECTS}\n`)
  mkdirSync(join(wt, 'scripts'), { recursive: true })
  writeFileSync(join(wt, CLEAN_TWIN_FUZZER_REL), 'process.exitCode = 0\n')
  git(wt, 'add', '-A')
  git(wt, '-c', 'user.name=t', '-c', 'user.email=t@t.test', 'commit', '-q', '-m', 'base')
  return wt
}

function localDisabledEnv(): NodeJS.ProcessEnv {
  const state = join(scratch(), 'state')
  mkdirSync(state, { recursive: true })
  const pool = { nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1'] }
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
  return {
    HOME: process.env.HOME,
    PATH: process.env.PATH,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: scratch(),
  }
}

/** Virtual clock: `sleep` advances `now` without real waiting. */
function fakeClock(): WaitClock {
  let t = 1_000_000
  return { now: () => t, sleep: ms => void (t += ms) }
}

/** Every pick answers `wait <reason>`; nothing else may be called. */
const refusing =
  (reason: string): SchedulerSpawn =>
  args => {
    assert.equal(args[0], 'pick', `unexpected scheduler call ${args[0]}`)
    return { status: 3, stdout: `${JSON.stringify({ action: 'wait', reason })}\n`, stderr: '' }
  }

function precheck(scheduler: SchedulerSpawn, lines: string[]) {
  return () =>
    cleanTwinFuzzPrecheck(
      { stream: 'ctwin-stream', branch: 'agents/ctwin', localWorktree: worktree() },
      {
        say: l => void lines.push(l),
        spawnSync: () => assert.fail('the fuzzer must not run locally while local is disabled'),
        env: localDisabledEnv(),
        head: () => 'a'.repeat(40),
        scheduler,
        clock: fakeClock(),
      },
    )
}

describe('cleanTwinFuzzPrecheck unplaced outcomes', () => {
  test('a spent capacity wait throws and settles as kernel-check-unplaced, never a returned failure', () => {
    const lines: string[] = []
    assert.throws(precheck(refusing('pool_saturated'), lines), KernelCheckUnplacedError)
    const said: string[] = []
    const settled = settleKernelCheckUnplaced(
      precheck(refusing('pool_saturated'), []),
      'ctwin-stream',
      l => void said.push(l),
    )
    assert.ok(settled && 'ok' in settled, JSON.stringify(settled))
    assert.equal(settled.detail, KERNEL_CHECK_UNPLACED)
    assert.match(settled.reason, /^pick: pool_saturated; capacity wait spent/)
    assert.match(said.join('\n'), /KERNEL_CHECK_UNPLACED job=ctwin-stream/)
    assert.ok(!lines.some(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_FAILED')), lines.join('\n'))
  })

  test('a routing miss fails closed in place: no rejection, no throw', () => {
    const lines: string[] = []
    const out = precheck(refusing('no_eligible_node'), lines)()
    assert.deepEqual(out, {
      detail: 'clean-twin fuzzer not run (routing: pick: no_eligible_node); failing closed',
      rejection: null,
    })
    assert.ok(lines.some(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_FAILED job=ctwin-stream')))
  })
})
