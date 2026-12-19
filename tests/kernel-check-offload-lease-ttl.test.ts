/**
 * Kernel-check offload lease TTL (QA bug-hunt 5f6f7f95e P2 item 12): `runKernelCheck` picks node N as job kind
 * `merge-train-check` (pool-profiles LEASE_TTL_MS 5 min) and then blocks in `remote-exec` for up to its `timeoutMs` (10 min), where no
 * interval heartbeat can fire. pool-lease-hold `holdLeaseForWork` (blocking) renews the pick's lease through the
 * heartbeat primitive (pool-leases `renewPlacementLease`) to cover the whole run, so:
 *  - a check running past the `merge-train-check` TTL keeps its lease: a second pick for N while it runs waits
 *    (never placed on N), and the `finally` release finds the lease (no POST_JOB_OFFLOAD_LEASE_RELEASE_FAILED);
 *  - a lease already gone is logged (POST_JOB_OFFLOAD_LEASE_RENEW_FAILED) and the run continues, as with the interval
 *    heartbeat (merge-gate-placement `startLeaseHeartbeat`): the lease never decides the verdict.
 * Real git, the real lease ledger (a temp KOVO_POOL_LEASES_PATH) and the real offload router; only the pool-scheduler
 * wire and the ledger clock (`now`) are injected.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { kernelCheckResult, runKernelCheck } from '../scripts/lib/kernel-check-offload.mts'
import type { WaitClock } from '../scripts/lib/post-job-placement.mts'
import type { SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'
import {
  readLeaseSnapshot,
  releasePlacementLease,
  transactPlacement,
} from '../scripts/lib/pool-leases.mjs'
import { leaseTtlMs } from '../scripts/lib/pool-profiles.mjs'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function scratch(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-kcheck-ttl-')))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

type Env = Record<string, string | undefined>
const NODE = 'kovo-worker-1'
/** The kernel check's pool job kind (gate-class placement, pool-admission-order `workloadClassOf`). */
const CHECK_KIND = 'merge-train-check'
const CHECK_TTL_MS = leaseTtlMs(CHECK_KIND)
/** The kernel check's own run budget (merge-train-kernel-review KERNEL_REVIEW_CHILD_TIMEOUT_MS): 2x the check TTL. */
const RUN_TIMEOUT_MS = 10 * 60_000

/** `local` disabled (the check must offload) and a real lease ledger the test can read. */
function ledgerEnv(): Env {
  const state = join(scratch(), 'state')
  mkdirSync(state, { recursive: true })
  const pool = { nodes: [{ name: 'local', disabled: true }, NODE] }
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
  return {
    HOME: process.env.HOME,
    PATH: process.env.PATH,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: scratch(),
    KOVO_POOL_LEASES_PATH: join(state, 'pool-leases.json'),
  }
}

/** This checkout's object store: it holds POOL_REPO_GENESIS, so an alternate to it makes a fixture pool-served. */
const POOL_OBJECTS = join(
  git(process.cwd(), 'rev-parse', '--path-format=absolute', '--git-common-dir'),
  'objects',
)

/** A pool-served repo whose `scripts/check.mjs` prints `{ ok, args }` and exits 0. */
function repoFixture(): string {
  const repo = join(scratch(), 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(scratch(), 'init', '-q', '-b', 'main', repo)
  writeFileSync(join(repo, '.git/objects/info/alternates'), `${POOL_OBJECTS}\n`)
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'user.email', 't@t.test')
  const body = `process.stdout.write(JSON.stringify({ ok: true, args: process.argv.slice(2) }) + '\\n')\n`
  writeFileSync(join(repo, 'scripts', 'check.mjs'), body)
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  return repo
}

/** The ledger clock shared by the scheduler wire and the wait clock: starts at wall time, advanced by the test. */
function ledgerClock(): WaitClock & { advance: (ms: number) => void } {
  let t = Date.now()
  return { now: () => t, sleep: ms => void (t += ms), advance: ms => void (t += ms) }
}

const out = (status: number, body: object) => ({
  status,
  stdout: `${JSON.stringify(body)}\n`,
  stderr: '',
})

interface Wire {
  readonly sched: SchedulerSpawn
  readonly seen: string[]
  /** The decision of a second pick attempted on N while the remote check runs (past the `merge-train-check` TTL). */
  readonly midRunPick: string[]
  readonly released: boolean[]
}

/**
 * The pool-scheduler wire over the real ledger: `pick` places on N unless a live lease holds it (else `pool_saturated`),
 * recording a `merge-train-check` lease with the kind's TTL; `remote-exec` advances the clock past that TTL (within the run
 * budget), re-picks N, then runs `--cmd` in a worktree at the shipped ref; `release` drops the lease at that time.
 * `leaseId` overrides the id a placement reports (a lease already gone).
 */
function wire(
  repo: string,
  env: Env,
  clock: ReturnType<typeof ledgerClock>,
  leaseId?: string,
): Wire {
  const [seen, midRunPick, released] = [[] as string[], [] as string[], [] as boolean[]]
  const pick = (): { action: string; reason?: string; id?: string } => {
    const res = transactPlacement({
      select: ({ leases }) =>
        leases.some(l => l.node === NODE)
          ? { action: 'wait' }
          : { action: 'place', node: NODE, local: false },
      lease: () => ({
        jobKind: CHECK_KIND,
        caller: 'kernel-check-offload-lease-ttl.test',
        pid: process.pid,
        ttlMs: CHECK_TTL_MS,
        cores: 2,
        ramGb: 8,
        containers: 0,
      }),
      jobKind: CHECK_KIND,
      env,
      now: clock.now(),
    })
    return res.lease
      ? { action: 'place', id: res.lease.id }
      : { action: res.decision.action, reason: 'pool_saturated' }
  }
  const sched: SchedulerSpawn = args => {
    seen.push(args[0]!)
    const flag = (f: string) => args[args.indexOf(f) + 1]!
    if (args[0] === 'pick') {
      assert.equal(
        flag('--job'),
        CHECK_KIND,
        'the kernel check is billed as a gate-class merge-train-check',
      )
      const d = pick()
      if (d.action !== 'place') return out(3, { action: 'wait', reason: d.reason })
      return out(0, { action: 'place', node: NODE, host: NODE, leaseId: leaseId ?? d.id })
    }
    if (args[0] === 'release') {
      const ok = releasePlacementLease(flag('--lease-id'), { env, now: clock.now() })
      released.push(ok)
      return out(0, { leaseId: flag('--lease-id'), released: ok })
    }
    assert.equal(args[0], 'remote-exec')
    clock.advance(CHECK_TTL_MS + 60_000)
    midRunPick.push(pick().action)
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
  return { sched, seen, midRunPick, released }
}

function check(repo: string, env: Env, w: Wire, clock: WaitClock, lines: string[]) {
  return runKernelCheck({
    label: 'kernel-check',
    cwd: repo,
    local: [process.execPath, join(repo, 'scripts/check.mjs'), '--fail-on-pending'],
    remote: ['scripts/check.mjs', '--fail-on-pending'],
    checker: 'worktree',
    pinLocal: null,
    timeoutMs: RUN_TIMEOUT_MS,
    clock,
    env,
    runLocal: () => assert.fail('the kernel check must not run locally while local is disabled'),
    scheduler: w.sched,
    say: l => void lines.push(l),
  })
}

describe('kernel check offload: the placement lease covers the whole remote run', () => {
  it('a check running past the check TTL keeps N leased (no second placement) and its release succeeds', () => {
    assert.ok(
      CHECK_TTL_MS + 60_000 < RUN_TIMEOUT_MS,
      'the run outlives the check TTL within its budget',
    )
    const [repo, env, clock, lines] = [repoFixture(), ledgerEnv(), ledgerClock(), [] as string[]]
    const w = wire(repo, env, clock)
    const run = check(repo, env, w, clock, lines)
    assert.equal(run.where, 'remote', JSON.stringify(run))
    const r = kernelCheckResult(run)
    assert.equal(r.status, 0)
    assert.deepEqual(JSON.parse(r.stdout), { ok: true, args: ['--fail-on-pending'] })
    assert.deepEqual(w.seen, ['pick', 'remote-exec', 'release'])
    assert.deepEqual(w.midRunPick, ['wait'], 'no other job is placed on N while the check runs')
    assert.deepEqual(w.released, [true], 'the finally release finds the live lease')
    assert.ok(!lines.some(l => l.includes('LEASE_RELEASE_FAILED')), lines.join('\n'))
    assert.deepEqual(readLeaseSnapshot({ env, now: clock.now() }).leases, [])
  })

  it('a lease already gone is logged (never silent) and the check still runs remote', () => {
    const [repo, env, clock, lines] = [repoFixture(), ledgerEnv(), ledgerClock(), [] as string[]]
    const w = wire(repo, env, clock, 'pl-gone-0')
    const run = check(repo, env, w, clock, lines)
    assert.equal(run.where, 'remote', JSON.stringify(run))
    assert.equal(kernelCheckResult(run).status, 0)
    assert.deepEqual(w.seen, ['pick', 'remote-exec', 'release'])
    const renew = lines.filter(l => l.startsWith('POST_JOB_OFFLOAD_LEASE_RENEW_FAILED '))
    const ttl = RUN_TIMEOUT_MS + CHECK_TTL_MS
    assert.deepEqual(renew, [
      `POST_JOB_OFFLOAD_LEASE_RENEW_FAILED lease=pl-gone-0 ttl_ms=${ttl} (not_found (expired or pruned)); run continues`,
    ])
  })
})
