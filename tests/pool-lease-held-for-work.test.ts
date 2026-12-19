/**
 * Pool lease held for work (QA bug-hunt 55351bc6b rows 21-23): every remote pool run holds its pick's lease through
 * pool-lease-hold `holdLeaseForWork` for exactly the life of the work, so work outliving its job kind's TTL never loses
 * the node to another job. For each of the four call shapes (post-job offload `runOnPoolNodeAtRef`, the kernel FP fuzz
 * `runKernelFpFuzz`, the merge train's `local`-disabled base re-run `makeRerunTestsOnBase`, ci-heal's remote
 * `verifyLocalFiles`): while the remote run is in flight the ledger clock moves past the kind's TTL, a second pick
 * for the node waits (never re-placed), and the lease is gone after the work. A blocking hold with budget 0 throws
 * (still releasing), and an async hold heartbeats on the TTL cadence until its work settles.
 * QA bug-hunt f25ef5ceb: the same for the merge train's queued recheck `runBatchRemote` (async heartbeat over its
 * unbounded remote-exec), the post-land `poolVerifierOn` (async), and post-job `withPostJobPlacement` (blocking steps).
 * The real lease ledger (temp KOVO_POOL_LEASES_PATH) with an injected ledger clock anchored at wall time; only the
 * pool-scheduler wire is injected (no ssh).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { mock, test, type TestContext } from 'node:test'
import { verifyLocalFiles } from '../scripts/lib/ci-heal-local-verify.mts'
import { closeExit } from '../scripts/lib/merge-infra-verdict.mts'
import { runBatchRemote } from '../scripts/lib/merge-train-queued-recheck.mts'
import { makeRerunTestsOnBase } from '../scripts/lib/merge-batch-main-red.mts'
import { BASE_RERUN_SENTINEL } from '../scripts/lib/merge-batch-remote-rerun.mts'
import { holdLeaseForWork, type PoolLeaseHold } from '../scripts/lib/pool-lease-hold.mts'
import {
  readLeaseSnapshot,
  releasePlacementLease,
  transactPlacement,
} from '../scripts/lib/pool-leases.mjs'
import { leaseTtlMs } from '../scripts/lib/pool-profiles.mjs'
import { withPostJobPlacement } from '../scripts/lib/post-job-placement.mts'
import { type RunResult, runOnPoolNodeAtRef } from '../scripts/lib/post-job-remote-offload.mts'
import { poolVerifierOn } from '../scripts/lib/post-land-pool-verifier.mts'
import { runKernelFpFuzz } from '../scripts/post-merge-kernel-fp-fuzz.mts'

type Env = Record<string, string | undefined>
const NODE = 'kovo-worker-1'
const MIN = 60_000

function scratch(t: TestContext): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-lease-held-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function withEnv(t: TestContext, vars: Env): void {
  const prev = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  const set = (k: string, v: string | undefined) => {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  for (const [k, v] of Object.entries(vars)) set(k, v)
  t.after(() => {
    for (const [k, v] of Object.entries(prev)) set(k, v)
  })
}

/** The ledger clock: starts at wall time (the holds of the scheduler-wired sites renew at wall time), advanced here. */
function ledgerClock() {
  let t = Date.now()
  return { now: () => t, advance: (ms: number) => void (t += ms) }
}
type Clock = ReturnType<typeof ledgerClock>

/** One pool node over the real ledger at `env`: a pick places a `jobKind` lease on NODE unless a live lease holds it. */
function ledger(env: Env, clock: Clock, jobKind: string) {
  const midRun: string[] = []
  const released: boolean[] = []
  const pick = (): string | null => {
    const res = transactPlacement({
      select: ({ leases }) =>
        leases.some(l => l.node === NODE)
          ? { action: 'wait' }
          : { action: 'place', node: NODE, local: false },
      lease: () => ({
        jobKind,
        caller: 'pool-lease-held-for-work.test',
        pid: process.pid,
        ttlMs: leaseTtlMs(jobKind),
        cores: 2,
        ramGb: 8,
        containers: 0,
      }),
      jobKind,
      env,
      now: clock.now(),
    })
    return res.lease ? res.lease.id : null
  }
  return {
    pick,
    /** The remote run: the clock moves `ms` (past the kind's TTL), then another job tries to take NODE. */
    runFor: (ms: number) => {
      clock.advance(ms)
      midRun.push(pick() === null ? 'wait' : 'place')
    },
    release: (id: string) => {
      const ok = releasePlacementLease(id, { env, now: clock.now() })
      released.push(ok)
      return ok
    },
    midRun,
    released,
    live: () => readLeaseSnapshot({ env, now: clock.now() }).leases.filter(l => l.node === NODE),
  }
}

function ledgerEnv(t: TestContext): Env {
  const dir = scratch(t)
  return { PATH: process.env.PATH, KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json') }
}

const json = (status: number, body: object, stderr = ''): RunResult => ({
  status,
  stdout: `${JSON.stringify(body)}\n`,
  stderr,
})

/** The held-lease assertions every shape shares. */
function assertHeldThenReleased(l: ReturnType<typeof ledger>, ttlMs: number, ranMs: number): void {
  assert.ok(ranMs > ttlMs, 'the work outlived the kind TTL')
  assert.deepEqual(l.midRun, ['wait'], 'the node is never re-placed while the work runs')
  assert.deepEqual(l.released, [true], 'the finally release found the held lease')
  assert.deepEqual(l.live(), [], 'nothing holds the node after the work')
}

test('control: an unheld lease lapses at its kind TTL and the node is re-placed', t => {
  const clock = ledgerClock()
  const l = ledger(ledgerEnv(t), clock, 'worker-gate')
  assert.notEqual(l.pick(), null)
  l.runFor(leaseTtlMs('worker-gate') + MIN)
  assert.deepEqual(l.midRun, ['place'])
})

test('post-job offload: runOnPoolNodeAtRef holds a `tsc` lease across a remote-exec past the TTL', t => {
  const env = ledgerEnv(t)
  const clock = ledgerClock()
  const l = ledger(env, clock, 'tsc')
  const repo = scratch(t)
  spawnSync('git', ['init', '-q', repo])
  const ttl = leaseTtlMs('tsc')
  const said: string[] = []
  const out = runOnPoolNodeAtRef({
    label: 'lease-held',
    cwd: repo,
    baseRef: 'HEAD',
    argv: ['true'],
    writes: [],
    jobKind: 'tsc',
    timeoutMs: 2 * ttl,
    env,
    say: line => said.push(line),
    scheduler: args => {
      if (args[0] === 'pick')
        return json(0, { action: 'place', node: NODE, host: NODE, leaseId: l.pick() })
      if (args[0] === 'release') return json(l.release(args[2]!) ? 0 : 1, {})
      l.runFor(ttl + MIN)
      return json(0, { ok: true })
    },
  })
  assert.equal(out.where, 'remote')
  assertHeldThenReleased(l, ttl, ttl + MIN)
  assert.ok(!said.some(s => s.includes('LEASE_')), said.join('\n'))
})

test('kernel FP fuzz: runKernelFpFuzz holds a `worker-gate` lease across its long remote run', t => {
  const env = ledgerEnv(t)
  const clock = ledgerClock()
  const l = ledger(env, clock, 'worker-gate')
  const ttl = leaseTtlMs('worker-gate')
  const said: string[] = []
  const dir = scratch(t)
  const outcome = runKernelFpFuzz({
    sha: 'a'.repeat(40),
    repoDir: dir,
    stateDir: dir,
    receiptPath: join(dir, 'receipt.json'),
    dryRun: true,
    env,
    now: () => new Date(clock.now()),
    say: line => said.push(line),
    scheduler: args => {
      if (args[0] === 'pick')
        return json(0, { action: 'place', node: NODE, host: NODE, leaseId: l.pick() })
      if (args[0] === 'release') return json(0, { released: l.release(args[2]!) })
      l.runFor(4 * ttl)
      return json(1, { ok: false, reason: 'job_failed' })
    },
  })
  assert.equal(outcome.action, 'ran')
  assertHeldThenReleased(l, ttl, 4 * ttl)
  assert.ok(!said.some(s => s.includes('LEASE_')), said.join('\n'))
})

test('base re-run: the `local`-disabled pool re-run holds its lease for the remote wall cap + ship time', async t => {
  const root = scratch(t)
  const repo = join(root, 'repo')
  const env = ledgerEnv(t)
  mkdirSync(join(root, 'tmp'), { recursive: true })
  withEnv(t, {
    ...env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_STATE_DIR: root,
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, NODE] }),
    CI: undefined,
    KOVO_POOL_OFF: undefined,
  })
  const files = ['a', 'b', 'c', 'd', 'e'].map(n => `tests/${n}.test.ts`)
  for (const f of files) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), '// t\n')
  }
  const git = (...args: string[]) =>
    spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).stdout.trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const clock = ledgerClock()
  const l = ledger(process.env, clock, 'worker-gate')
  const ttl = leaseTtlMs('worker-gate')
  const ran = ttl + MIN // inside the 5-file re-run's (5 + 1) * 60 s wall cap + ship time
  const rerun = makeRerunTestsOnBase({
    say: () => {},
    scheduler: async () => args => {
      if (args[0] === 'pick')
        return json(0, { action: 'place', node: NODE, host: NODE, leaseId: l.pick() })
      if (args[0] === 'release') return json(l.release(args[2]!) ? 0 : 1, {})
      l.runFor(ran)
      const out = `${files.map(f => `PASS ${f}: 1 test(s)`).join('\n')}\n${BASE_RERUN_SENTINEL}0\n`
      return json(0, { ok: true, exitCode: 0 }, out)
    },
  })
  const v = await rerun({
    repo,
    baseSha: git('rev-parse', 'HEAD'),
    files,
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.deepEqual(v, { kind: 'conclusive', value: {} })
  assertHeldThenReleased(l, ttl, ran)
})

test('ci-heal: remote verification holds one `merge-gate` lease across every command on the node', t => {
  const env = ledgerEnv(t)
  const clock = ledgerClock()
  const l = ledger(env, clock, 'merge-gate')
  const ttl = leaseTtlMs('merge-gate')
  const files = ['tests/a.test.ts', 'tests/b.test.ts']
  const perFile = (ttl + MIN) / files.length
  const exec = (cmd: string, args: string[]) => {
    if (cmd !== process.execPath) return { code: 0, stdout: '' } // git probes of the run head
    if (args[1] === 'pick')
      return {
        code: 0,
        stdout: JSON.stringify({ action: 'place', node: NODE, host: NODE, leaseId: l.pick() }),
      }
    if (args[1] === 'release')
      return { code: 0, stdout: JSON.stringify({ released: l.release(args[3]!) }) }
    clock.advance(perFile)
    const nonce = /KOVO_HEAL_VERIFY_RESULT ([0-9a-f]{16}) /.exec(
      args[args.indexOf('--cmd') + 1]!,
    )![1]
    const b64 = Buffer.from('ℹ tests 1\nℹ pass 1\n').toString('base64')
    return {
      code: 0,
      stdout: '{}',
      stderr: `KOVO_HEAL_VERIFY_RESULT ${nonce} rc=0 stdout=${b64}\n`,
    }
  }
  const r = verifyLocalFiles({
    exec,
    root: scratch(t),
    headSha: 'b'.repeat(40),
    files,
    maxFiles: 5,
    placement: { kind: 'remote', transportTimeoutMs: 2 * MIN, env },
  }) as { verdict: string; ranOn?: object }
  l.runFor(0) // the last command just finished, past the TTL since the pick
  assert.equal(r.verdict, 'local_green', JSON.stringify(r))
  assert.deepEqual(r.ranOn, { node: NODE, host: NODE, leaseReleased: true })
  assert.deepEqual(l.midRun, ['place'], 'after the work the node is free again')
  assert.deepEqual(l.released, [true])
})

test('ci-heal: mid-verification the node stays held past the TTL', t => {
  const env = ledgerEnv(t)
  const clock = ledgerClock()
  const l = ledger(env, clock, 'merge-gate')
  const ttl = leaseTtlMs('merge-gate')
  const files = ['tests/a.test.ts', 'tests/b.test.ts']
  let execs = 0
  const exec = (cmd: string, args: string[]) => {
    if (cmd !== process.execPath) return { code: 0, stdout: '' }
    if (args[1] === 'pick')
      return {
        code: 0,
        stdout: JSON.stringify({ action: 'place', node: NODE, host: NODE, leaseId: l.pick() }),
      }
    if (args[1] === 'release')
      return { code: 0, stdout: JSON.stringify({ released: l.release(args[3]!) }) }
    execs += 1
    if (execs === files.length) l.runFor((ttl + MIN) / 2)
    else clock.advance((ttl + MIN) / 2)
    const nonce = /KOVO_HEAL_VERIFY_RESULT ([0-9a-f]{16}) /.exec(
      args[args.indexOf('--cmd') + 1]!,
    )![1]
    const b64 = Buffer.from('ℹ tests 1\nℹ pass 1\n').toString('base64')
    return {
      code: 0,
      stdout: '{}',
      stderr: `KOVO_HEAL_VERIFY_RESULT ${nonce} rc=0 stdout=${b64}\n`,
    }
  }
  verifyLocalFiles({
    exec,
    root: scratch(t),
    headSha: 'b'.repeat(40),
    files,
    maxFiles: 5,
    placement: { kind: 'remote', transportTimeoutMs: 2 * MIN, env },
  })
  assertHeldThenReleased(l, ttl, ttl + MIN)
})

function directHold(t: TestContext, jobKind: string) {
  const env = ledgerEnv(t)
  const clock = ledgerClock()
  const l = ledger(env, clock, jobKind)
  const said: string[] = []
  const hold: PoolLeaseHold = {
    leaseId: l.pick(),
    jobKind,
    env,
    now: clock.now,
    tag: 'TEST',
    say: line => said.push(line),
    release: id => l.release(id),
  }
  return { l, clock, hold, said }
}

test('a blocking hold with budget 0 fails loudly: the work never runs and the lease is still released', t => {
  const { l, hold } = directHold(t, 'worker-gate')
  let ran = false
  const run = () => {
    ran = true
  }
  assert.throws(
    () => holdLeaseForWork(hold, { kind: 'blocking', budgetMs: 0, run }),
    /positive run budget/,
  )
  assert.equal(ran, false)
  assert.deepEqual(l.released, [true])
  assert.throws(() =>
    holdLeaseForWork(hold, { kind: 'blocking_steps', run: step => step(Number.NaN, run) }),
  )
})

test('a refused renew is logged and the work still runs (the lease never decides a verdict)', t => {
  const { l, hold, said } = directHold(t, 'worker-gate')
  releasePlacementLease(hold.leaseId!, { env: hold.env })
  const v = holdLeaseForWork(hold, { kind: 'blocking', budgetMs: MIN, run: () => 'ran' })
  assert.equal(v, 'ran')
  assert.ok(
    said.some(s => s.startsWith('TEST_LEASE_RENEW_FAILED')),
    said.join('\n'),
  )
  assert.ok(
    said.some(s => s.startsWith('TEST_LEASE_RELEASE_FAILED')),
    said.join('\n'),
  )
  assert.deepEqual(l.released, [false])
})

test('an async hold heartbeats on the TTL cadence until the work settles, then releases', async t => {
  mock.timers.enable({ apis: ['setInterval'] })
  t.after(() => mock.timers.reset())
  const { l, clock, hold } = directHold(t, 'worker-gate')
  const ttl = leaseTtlMs('worker-gate')
  let settle: (v: string) => void = () => {}
  const work = new Promise<string>(r => (settle = r))
  const held = holdLeaseForWork(hold, { kind: 'async', run: () => work })
  const tick = Math.floor(ttl / 3)
  for (let i = 0; i < 6; i += 1) {
    clock.advance(tick)
    mock.timers.tick(tick)
  }
  l.runFor(0)
  assert.deepEqual(l.midRun, ['wait'], 'two TTLs in, the heartbeat still holds the node')
  settle('done')
  assert.equal(await held, 'done')
  assert.deepEqual(l.released, [true])
  assert.deepEqual(l.live(), [])
})

/** Drive the async heartbeat (mocked setInterval) and the ledger clock together for `ms`, in TTL/3 ticks. */
function heartbeatFor(clock: Clock, ttlMs: number, ms: number): void {
  const tick = Math.floor(ttlMs / 3)
  for (let done = 0; done < ms; done += tick) {
    clock.advance(tick)
    mock.timers.tick(tick)
  }
}

test('queued recheck: runBatchRemote holds its `tsc` lease across an unbounded remote-exec past the TTL', async t => {
  mock.timers.enable({ apis: ['setInterval'] })
  t.after(() => mock.timers.reset())
  const env = ledgerEnv(t)
  const clock = ledgerClock()
  const l = ledger(env, clock, 'tsc')
  const ttl = leaseTtlMs('tsc')
  const run = await runBatchRemote({
    repo: scratch(t),
    mainSha: 'c'.repeat(40),
    env,
    jobs: [],
    typecheck: null,
    pool: {
      scheduler: args => {
        if (args[0] === 'pick')
          return json(0, { action: 'place', node: NODE, host: NODE, leaseId: l.pick() })
        return json(l.release(args[2]!) ? 0 : 1, {})
      },
      remoteExec: async args => {
        assert.equal(args[0], 'remote-exec')
        heartbeatFor(clock, ttl, 2 * ttl)
        l.runFor(0)
        return json(0, { ok: true })
      },
      now: clock.now,
    },
  })
  assert.equal(run.kind, 'ran')
  assertHeldThenReleased(l, ttl, 2 * ttl)
})

test('post-land verifier: poolVerifierOn holds its `worker-gate` lease across the remote verify', async t => {
  mock.timers.enable({ apis: ['setInterval'] })
  t.after(() => mock.timers.reset())
  const env = ledgerEnv(t)
  const clock = ledgerClock()
  const l = ledger(env, clock, 'worker-gate')
  const ttl = leaseTtlMs('worker-gate')
  const child = (stdout: string, stderr = '') => ({ exit: closeExit(0, null, ''), stdout, stderr })
  const verify = poolVerifierOn(scratch(t), {
    scheduler: async args => {
      if (args[0] === 'pick')
        return child(JSON.stringify({ action: 'place', node: NODE, host: NODE, leaseId: l.pick() }))
      const cmd = args[args.indexOf('--cmd') + 1]!
      const nonce = /KOVO_POST_LAND_VERIFY_RESULT ([0-9a-f]{16})/.exec(cmd)![1]
      heartbeatFor(clock, ttl, 2 * ttl)
      l.runFor(0)
      return child('{"ok":true}', `KOVO_POST_LAND_VERIFY_RESULT ${nonce} rc=0\n`)
    },
    schedulerSync: args => ({ stdout: JSON.stringify({ released: l.release(args[2]!) }) }),
    env,
    now: clock.now,
    sleep: async () => assert.fail('a placed pick never sleeps'),
  })
  assert.deepEqual(await verify('true', 'trig-1', 'd'.repeat(40)), { kind: 'pass', node: NODE })
  assertHeldThenReleased(l, ttl, 2 * ttl)
})

test('post-job placement: withPostJobPlacement holds the pick across a blocking step past the TTL', t => {
  const env = { ...process.env, ...ledgerEnv(t), KOVO_POOL_OFF: '', CI: '' }
  const clock = ledgerClock()
  const kind = 'pre-enqueue-check'
  const l = ledger(env, clock, kind)
  const ttl = leaseTtlMs(kind)
  const said: string[] = []
  const spawnSync = (_cmd: string, args: readonly string[]) => {
    const sub = args[0]?.endsWith('pool-scheduler.mjs') ? args[1] : null
    const out = (status: number, body: object) => ({ status, stdout: `${JSON.stringify(body)}\n` })
    if (sub === 'pick')
      return out(0, { action: 'place', node: NODE, host: NODE, local: false, leaseId: l.pick() })
    if (sub === 'release') return out(l.release(args[3]!) ? 0 : 1, {})
    return out(0, {})
  }
  const repoRoot = join(dirname(new URL(import.meta.url).pathname), '..')
  const job = { stream: 'feat', branch: 'agents/feat', localWorktree: repoRoot }
  const deps = {
    repoRoot,
    env,
    say: (s: string) => said.push(s),
    spawnSync,
    clock: { ...clock, sleep: clock.advance },
  }
  const where = withPostJobPlacement(job, kind, deps, (p, step) =>
    step(2 * ttl, () => {
      l.runFor(ttl + MIN)
      return p.where
    }),
  )
  assert.equal(where, 'remote', said.join('\n'))
  assertHeldThenReleased(l, ttl, ttl + MIN)
  assert.ok(!said.some(s => s.includes('LEASE_')), said.join('\n'))
})
