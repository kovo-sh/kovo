/**
 * Kernel-check capacity wait (scripts/lib/kernel-check-offload.mts `runKernelCheck`), with `local` disabled:
 *  - a pick refused for a transient capacity reason (`pool_saturated`) is re-run after a POST_JOB_OFFLOAD_WAIT
 *    within the caller's `timeoutMs`, so saturated-twice-then-placed runs remote and its framed verdict is used;
 *  - a pool saturated until the budget ends stays a failed check (never a pass) whose chain detail is
 *    `kernel-check-unplaced`, never `kernel-review-failed` (`settleKernelCheckUnplaced` / `runKernelReviewChain`);
 *  - a routing miss (`no_eligible_node`, an unreachable remote, a throwing transport) fails at once (no wait), and so
 *    does a capacity miss on a repo the pool never serves (no POOL_REPO_GENESIS: a later pick could not ship it).
 * Real git + the real offload router; only the pool-scheduler wire and the wait clock are injected.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  KERNEL_CHECK_UNPLACED,
  KernelCheckUnplacedError,
  kernelCheckResult,
  runKernelCheck,
  settleKernelCheckUnplaced,
  type KernelCheckSpec,
} from '../scripts/lib/kernel-check-offload.mts'
import { POST_JOB_WAIT_PROBE_MS, type WaitClock } from '../scripts/lib/post-job-placement.mts'
import type { SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'

const kr = (await import(
  new URL('../scripts/lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as {
  KERNEL_REVIEW_FAILED: string
  runKernelReviewChain: (
    job: object,
    deps: object,
  ) => { ok: boolean; detail?: string; reason?: string }
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function scratch(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-kcheck-wait-')))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

type Env = Record<string, string | undefined>
function localDisabledEnv(): Env {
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

/** This checkout's object store: it holds POOL_REPO_GENESIS, so an alternate to it makes a fixture pool-served. */
const POOL_OBJECTS = join(
  git(process.cwd(), 'rev-parse', '--path-format=absolute', '--git-common-dir'),
  'objects',
)

/**
 * A repo whose `scripts/check.mjs` prints `{ ok, args }` and exits 0; `poolServed` borrows this checkout's objects
 * (git alternates) so post-job-placement `poolServesRepo` sees POOL_REPO_GENESIS, as in a real kovo worktree.
 */
function repoFixture(poolServed = true): string {
  const repo = join(scratch(), 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(scratch(), 'init', '-q', '-b', 'main', repo)
  if (poolServed) writeFileSync(join(repo, '.git/objects/info/alternates'), `${POOL_OBJECTS}\n`)
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'user.email', 't@t.test')
  const body = `process.stdout.write(JSON.stringify({ ok: true, args: process.argv.slice(2) }) + '\\n')\n`
  writeFileSync(join(repo, 'scripts', 'check.mjs'), body)
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  return repo
}

/** A virtual clock: `sleep` advances `now` (no real waiting) and records each sleep. */
function fakeClock(): WaitClock & { slept: number[] } {
  let t = 1_000_000
  const slept: number[] = []
  return { slept, now: () => t, sleep: ms => void (slept.push(ms), (t += ms)) }
}

const wait = (reason: string) => ({
  status: 3,
  stdout: `${JSON.stringify({ action: 'wait', reason })}\n`,
  stderr: '',
})

/** `pick` answers from `picks` (the last repeats); `remote-exec` runs `--cmd` in a worktree at the shipped ref. */
function scheduler(repo: string, picks: readonly string[], seen: string[]): SchedulerSpawn {
  let n = 0
  return args => {
    seen.push(args[0]!)
    const flag = (f: string) => args[args.indexOf(f) + 1]!
    if (args[0] === 'pick') {
      const next = picks[Math.min(n++, picks.length - 1)]!
      if (next !== 'place') return wait(next)
      const d = { action: 'place', node: 'kovo-worker-1', host: 'kovo-worker-1', leaseId: 'L1' }
      return { status: 0, stdout: `${JSON.stringify(d)}\n`, stderr: '' }
    }
    if (args[0] === 'release') return { status: 0, stdout: '{}\n', stderr: '' }
    assert.equal(args[0], 'remote-exec')
    const wt = join(scratch(), 'remote-wt')
    git(repo, 'worktree', 'add', '-q', '--detach', wt, flag('--base-ref'))
    try {
      const r = spawnSync('sh', ['-c', flag('--cmd')], { cwd: wt, encoding: 'utf8' })
      const res = { ok: r.status === 0, exitCode: r.status, fallbackLocal: false }
      return {
        status: r.status,
        stdout: `${JSON.stringify(res)}\n`,
        stderr: `${r.stdout}${r.stderr}`,
      }
    } finally {
      git(repo, 'worktree', 'remove', '--force', wt)
    }
  }
}

const BUDGET_MS = 3 * POST_JOB_WAIT_PROBE_MS
function spec(
  repo: string,
  sched: SchedulerSpawn,
  clock: WaitClock,
  lines: string[],
): KernelCheckSpec {
  return {
    label: 'kernel-check',
    cwd: repo,
    local: [process.execPath, join(repo, 'scripts/check.mjs'), '--fail-on-pending'],
    remote: ['scripts/check.mjs', '--fail-on-pending'],
    checker: 'worktree',
    pinLocal: null,
    timeoutMs: BUDGET_MS,
    clock,
    env: localDisabledEnv(),
    runLocal: () => assert.fail('the kernel check must not run locally while local is disabled'),
    scheduler: sched,
    say: l => void lines.push(l),
  }
}
const waitLines = (lines: readonly string[]) =>
  lines.filter(l => l.startsWith('POST_JOB_OFFLOAD_WAIT '))

describe('runKernelCheck capacity wait', () => {
  it('saturated twice then placed: waits, re-picks, runs remote and uses its verdict', () => {
    const repo = repoFixture()
    const [seen, lines, clock] = [[] as string[], [] as string[], fakeClock()]
    const sched = scheduler(repo, ['pool_saturated', 'pool_saturated', 'place'], seen)
    const run = runKernelCheck(spec(repo, sched, clock, lines))
    assert.equal(run.where, 'remote')
    const r = kernelCheckResult(run)
    assert.equal(r.status, 0)
    assert.deepEqual(JSON.parse(r.stdout), { ok: true, args: ['--fail-on-pending'] })
    assert.deepEqual(seen, ['pick', 'pick', 'pick', 'remote-exec', 'release'])
    assert.deepEqual(clock.slept, [POST_JOB_WAIT_PROBE_MS, POST_JOB_WAIT_PROBE_MS])
    const waits = waitLines(lines)
    assert.equal(waits.length, 2, lines.join('\n'))
    assert.match(
      waits[1]!,
      new RegExp(
        `^POST_JOB_OFFLOAD_WAIT label=kernel-check reason="pick: pool_saturated" attempt=2 waited_ms=${POST_JOB_WAIT_PROBE_MS} budget_ms=${BUDGET_MS}$`,
      ),
    )
  })

  it('saturated until the budget ends: a failed check (never a pass) settled as kernel-check-unplaced', () => {
    const repo = repoFixture()
    const [seen, lines, clock] = [[] as string[], [] as string[], fakeClock()]
    const run = runKernelCheck(spec(repo, scheduler(repo, ['pool_saturated'], seen), clock, lines))
    assert.ok(run.where === 'unplaced' && run.cause === 'capacity', JSON.stringify(run))
    assert.match(
      run.reason,
      new RegExp(
        `^pick: pool_saturated; capacity wait spent \\(waited_ms=${BUDGET_MS} budget_ms=${BUDGET_MS}\\)$`,
      ),
    )
    assert.ok(!seen.includes('remote-exec'), 'nothing ran')
    assert.equal(
      clock.slept.reduce((a, b) => a + b, 0),
      BUDGET_MS,
      'the wait never outlives the budget',
    )
    assert.equal(waitLines(lines).length, 3)
    assert.throws(() => kernelCheckResult(run), KernelCheckUnplacedError)
    const said: string[] = []
    const settled = settleKernelCheckUnplaced(
      () => kernelCheckResult(run),
      'p0-stream',
      l => void said.push(l),
    )
    assert.deepEqual(settled, { ok: false, detail: KERNEL_CHECK_UNPLACED, reason: run.reason })
    assert.equal(KERNEL_CHECK_UNPLACED, 'kernel-check-unplaced')
    assert.match(said.join('\n'), /^\[kovo-dispatch\] KERNEL_CHECK_UNPLACED job=p0-stream reason=/)
    assert.doesNotMatch(said.join('\n'), /KERNEL_REVIEW_FAILED/)
  })

  it('a routing miss (or capacity on a repo the pool never serves) fails at once: no wait, status null', () => {
    const repo = repoFixture()
    const unreachable: SchedulerSpawn = args =>
      args[0] === 'pick'
        ? { status: 0, stdout: '{"action":"place","node":"w3","leaseId":null}\n', stderr: '' }
        : { status: 75, stdout: '{"fallbackLocal":true,"reason":"ssh_unreachable"}\n', stderr: '' }
    const throwing: SchedulerSpawn = () => {
      throw new Error('scheduler transport broke')
    }
    const notServed = repoFixture(false)
    const cases: Array<[string, SchedulerSpawn, RegExp]> = [
      [repo, scheduler(repo, ['no_eligible_node'], []), /^pick: no_eligible_node$/],
      [repo, unreachable, /^remote w3 unreachable: ssh_unreachable$/],
      [repo, throwing, /^kernel check routing failed: scheduler transport broke$/],
      [
        notServed,
        scheduler(notServed, ['pool_saturated'], []),
        /^pick: pool_saturated; repo-not-pool-served$/,
      ],
    ]
    for (const [cwd, sched, reason] of cases) {
      const [lines, clock] = [[] as string[], fakeClock()]
      const run = runKernelCheck(spec(cwd, sched, clock, lines))
      assert.ok(run.where === 'unplaced' && run.cause === 'routing', JSON.stringify(run))
      assert.match(run.reason, reason)
      assert.deepEqual([clock.slept, waitLines(lines)], [[], []])
      assert.equal(kernelCheckResult(run).status, null)
    }
  })
})

describe('runKernelReviewChain unplaced settlement', () => {
  const KERNEL_FILE = 'src/server/kernel/oracles/compute-expr.ts'
  const job = { stream: 's1', branch: 'agents/s1', localWorktree: '/wt/s1', baseSha: 'abc' }
  const deps = (exists: () => boolean, say: (l: string) => void) => ({
    repoRoot: '/repo',
    say,
    readFile: () => JSON.stringify({ version: 1, files: [KERNEL_FILE] }),
    spawnSync: () => ({ status: 0, stdout: `${KERNEL_FILE}\n`, stderr: '' }),
    exists,
  })

  it('a kernel check unplaced mid-chain is detail kernel-check-unplaced; any other throw propagates', () => {
    const said: string[] = []
    const unplaced = () => {
      throw new KernelCheckUnplacedError('pick: pool_saturated; capacity wait spent')
    }
    const r = kr.runKernelReviewChain(
      job,
      deps(unplaced, l => void said.push(l)),
    )
    assert.deepEqual(r, {
      ok: false,
      detail: KERNEL_CHECK_UNPLACED,
      reason: 'pick: pool_saturated; capacity wait spent',
    })
    assert.notEqual(r.detail, kr.KERNEL_REVIEW_FAILED)
    assert.ok(
      said.some(l => l.includes('KERNEL_CHECK_UNPLACED job=s1')),
      said.join('\n'),
    )
    const broken = () => {
      throw new Error('unrelated bug')
    }
    assert.throws(
      () =>
        kr.runKernelReviewChain(
          job,
          deps(broken, () => {}),
        ),
      /unrelated bug/,
    )
  })
})
