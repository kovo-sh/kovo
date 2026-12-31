/**
 * A full pool delays a finished job, it never ends it:
 *  - the preflight gate and the deliverable check wait for a machine without a time limit and then run once; a pool fault,
 *    a job no machine can take and a pre-queue check end as before (fake clock, scripted pool);
 *  - `no_eligible_node` is said only when no refusal can pass (the real pick, over nodes it used to leave out unnamed);
 *  - a run that is stopped while it waits leaves no waiter and no lease (real processes);
 *  - the infra-fault retry of a DAG job runs once, also when nothing waits on the job.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import {
  DAG_EARLY_FAILURES_FILE,
  type NodeFailure,
  onDagNodeFailed,
  PREFLIGHT_INFRA_FAULT,
} from '../scripts/lib/dag-runner.mts'
import { runJobDoneHook } from '../scripts/lib/deliverable-retry-resume.mts'
import { appendHealthRows } from '../scripts/lib/gate-worker-health.mts'
import { DELIVERABLE_CHECK_INFRA_FAULT_DETAIL } from '../scripts/lib/host-deliverable-gate.mts'
import { type JobDoneHeavyKind, jobDoneHeavyRunner } from '../scripts/lib/job-done-offload.mts'
import { resolveKovoStatePath } from '../scripts/lib/kovo-state-dir.mts'
import { createMemoryLeaseStore, transactPlacement } from '../scripts/lib/pool-leases.mjs'
import { fileBoard, memoryBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import {
  POST_JOB_KIND,
  type PostJobKind,
  type SpawnFn,
  type WaitClock,
  withPostJobPlacement,
} from '../scripts/lib/post-job-placement.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(import.meta.dirname, '..')
const MIN = 60_000
const LIMIT_MS = 10 * MIN
const root = mkdtempSync(join(tmpdir(), 'finished-work-waits-'))
after(() => rmSync(root, { recursive: true, force: true }))

type Decision = Record<string, unknown> & { action: string }
const FULL: Decision = { action: 'wait', reason: 'pool_saturated' }
/** What the pick answers when each refusal of the moment passes. */
const PASSING: Decision = { action: 'wait', reason: 'nodes_unavailable' }
const NEVER: Decision = { action: 'wait', reason: 'no_eligible_node' }
const FAULT: Decision = { action: 'wait', reason: 'lease_ledger_unavailable' }
const PLACE: Decision = { action: 'place', node: 'w1', host: 'w1', leaseId: 'L1' }

const state = join(root, 'state')
mkdirSync(state)
writeFileSync(
  join(state, 'compute-pool.json'),
  JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'w1'] }),
)
const poolEnv = { PATH: process.env.PATH, HOME: root, KOVO_STATE_DIR: state, KOVO_TMPDIR: root }

/** A pool whose answer depends on the time; each wait takes as long as it was asked to, or `stepMs`. */
function scriptedPool(at: (now: number) => Decision, stepMs?: number) {
  let now = 0
  const seen: string[] = []
  const pass = (ms: number) => void (now += stepMs ?? ms)
  const clock: WaitClock = {
    now: () => now,
    sleep: pass,
    mark: () => ({ path: null, offset: 0 }),
    wake: (_since, ms) => (pass(ms), 'timeout'),
  }
  const answer = (args: readonly string[]) => {
    seen.push(args[0]!)
    const d = args[0] === 'pick' ? at(now) : { ok: true }
    return { status: 0, stdout: `${JSON.stringify(d)}\n`, stderr: '' }
  }
  return { clock, answer, now: () => now, count: (verb: string) => seen.filter(v => v === verb) }
}

function placed(kind: PostJobKind, at: (now: number) => Decision) {
  const pool = scriptedPool(at)
  const spawnSync: SpawnFn = (_cmd, args) => pool.answer(args.slice(1))
  const env = { ...poolEnv, KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: String(LIMIT_MS) }
  const job = { stream: 's', branch: 'agents/s', localWorktree: ROOT }
  const deps = { repoRoot: ROOT, env, spawnSync, clock: pool.clock }
  let runs = 0
  const p = withPostJobPlacement(job, kind, deps, x => ((runs += 1), x))
  const reason = p.where === 'unplaced' ? p.reason : ''
  return { where: p.where, reason, runs, ms: pool.now(), picks: pool.count('pick').length }
}

const fullUntil = (ms: number) => (now: number) => (now < ms ? FULL : PLACE)

describe('the preflight gate', () => {
  const gate = (at: (now: number) => Decision) => placed(POST_JOB_KIND.gate, at)

  test('full for 40 minutes, then free: it runs once', () => {
    const r = gate(fullUntil(40 * MIN))
    assert.deepEqual([r.where, r.runs, r.ms], ['remote', 1, 40 * MIN])
  })
  test('a pick with only passing refusals between two full ones: the wait goes on', () => {
    const r = gate(now => (now === 20 * MIN ? PASSING : fullUntil(40 * MIN)(now)))
    assert.deepEqual([r.where, r.ms], ['remote', 40 * MIN])
  })
  test('no machine can ever take it: ends at once', () => {
    for (const d of [NEVER, { action: 'refuse', reason: 'node_role_gate_only' }]) {
      const r = gate(() => d)
      assert.deepEqual([r.where, r.picks, r.ms], ['unplaced', 1, 0])
    }
  })
  test('a pool fault ends at its limit, counted from the fault and not from the full pool before it', () => {
    const only = gate(() => FAULT)
    assert.deepEqual([only.where, only.ms], ['unplaced', LIMIT_MS])
    assert.match(only.reason, /lease_ledger_unavailable.*remote wait deadline/)
    const later = gate(now => (now < 30 * MIN ? FULL : FAULT))
    assert.deepEqual([later.where, later.ms], ['unplaced', 30 * MIN + LIMIT_MS])
    const passed = gate(now => (now === 30 * MIN ? FAULT : fullUntil(45 * MIN)(now)))
    assert.deepEqual([passed.where, passed.ms], ['remote', 45 * MIN])
  })
})

test('a pre-queue check still gives up at its limit', () => {
  const r = placed(POST_JOB_KIND.preEnqueue, fullUntil(40 * MIN))
  assert.deepEqual([r.where, r.runs, r.ms], ['unplaced', 1, LIMIT_MS])
  assert.match(r.reason, /pool_saturated\); remote wait deadline/)
})

describe('the deliverable check', () => {
  const repo = join(root, 'repo')
  const git = (...args: string[]) => {
    const id = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
    const r = spawnSync('git', ['-C', repo, ...id, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  // Borrow this checkout's objects: the pool serves a repo that holds its genesis commit.
  const objects = spawnSync(
    'git',
    ['-C', ROOT, 'rev-parse', '--path-format=absolute', '--git-path', 'objects'],
    { encoding: 'utf8' },
  ).stdout
  writeFileSync(join(repo, '.git', 'objects', 'info', 'alternates'), objects)
  git('commit', '-q', '--allow-empty', '-m', 'base')

  const check = (at: (now: number) => Decision, kind: JobDoneHeavyKind = 'deliverableExitCmd') => {
    const pool = scriptedPool(at, 4 * MIN)
    const r = jobDoneHeavyRunner(
      args => pool.answer(args),
      pool.clock,
    )({
      kind,
      cwd: repo,
      argv: ['true'],
      timeoutMs: 20 * MIN,
      env: poolEnv,
      runLocal: () => assert.fail('never on this host'),
      say: () => {},
    })
    const count = (verb: string) => pool.count(verb).length
    return { status: r.status, why: r.stderr, runs: count('remote-exec'), ms: pool.now(), count }
  }

  test('full for 40 minutes, with a passing refusal in between, then free: it runs once', () => {
    const r = check(now => (now === 8 * MIN ? PASSING : fullUntil(40 * MIN)(now)))
    assert.deepEqual([r.status, r.runs, r.ms], [0, 1, 40 * MIN], r.why)
    assert.equal(r.count('release'), 1)
  })
  test('no machine can take it, or a pool fault: ends at once, never run', () => {
    for (const d of [NEVER, FAULT]) {
      const r = check(() => d)
      assert.deepEqual([r.status, r.runs, r.ms], [null, 0, 0])
      assert.match(r.why, new RegExp(`pick: ${d.reason}`))
    }
  })
  test('the other job-done children keep their limit', () => {
    const r = check(fullUntil(40 * MIN), 'flakeRecheck')
    assert.deepEqual([r.status, r.runs, r.ms], [null, 0, 20 * MIN])
  })
})

describe('no_eligible_node is final', () => {
  type Row = Record<string, unknown> & { name: string }
  const GB = 1024 * 1024
  const node = (name: string, more: object = {}): Row => ({
    ...{ name, host: name, local: false, interactive: false, online: true, load1: 1, load5: 1 },
    ...{ nproc: 32, memTotalKb: 128 * GB, memAvailKb: 110 * GB, diskAvailGb: 500 },
    ...{ hasClaude: true, hasDocker: true, hasKvm: true, heavyProcs: { total: 0 } },
    ...more,
  })
  const GONE = { state: 'terminated' }

  async function pick(
    nodes: Row[],
    o: { requiredCap?: string; held?: string[]; unhealthy?: string } = {},
  ) {
    const { pickWithLeases } = (await import('../scripts/pool-scheduler.mjs' as string)) as {
      pickWithLeases: (n: Row[], opts: object, at: object) => { decision: Decision }
    }
    const env = { HOME: root, KOVO_STATE_DIR: mkdtempSync(join(root, 'pick-')) }
    const board = memoryBoard()
    if (o.held) {
      const waiter = { owner: 'c', pid: process.ppid, job: 'merge-gate', priority: 'critical' }
      board.put('c', { ...waiter, since: Date.now(), nodes: o.held })
    }
    if (o.unhealthy) {
      const fault = { kind: 'gate_infra', node: o.unhealthy, reason: 'ssh_unreachable' } as const
      const at = new Date().toISOString()
      appendHealthRows(
        resolveKovoStatePath('gate', env),
        [fault, fault, fault].map(r => ({ ...r, at })),
      )
    }
    const opts = { job: 'pre-enqueue-check', leasePid: process.pid, requiredCap: o.requiredCap }
    const { decision } = pickWithLeases(nodes, opts, {
      store: createMemoryLeaseStore(),
      env,
      board,
    })
    return [decision.reason, decision.rejected]
  }

  test('a draining node may come back; a terminated one, or one without the capability, is final', async () => {
    assert.deepEqual(await pick([node('a', { state: 'draining' }), node('b', GONE)]), [
      'nodes_unavailable',
      [
        { node: 'a', reason: 'not_online:draining' },
        { node: 'b', reason: 'not_online:terminated' },
      ],
    ])
    assert.equal((await pick([node('b', GONE)]))[0], 'no_eligible_node')
    const lacks = await pick([node('a')], { requiredCap: 'podman' })
    assert.equal(lacks[0], 'no_eligible_node')
  })
  test('a node held for a critical job, or quarantined, is named and waited for', async () => {
    const nodes = [node('a'), node('b', GONE)]
    const gone = { node: 'b', reason: 'not_online:terminated' }
    assert.deepEqual(await pick(nodes, { held: ['a'] }), [
      'nodes_unavailable',
      [{ node: 'a', reason: 'held_for_critical' }, gone],
    ])
    assert.deepEqual(await pick(nodes, { unhealthy: 'a' }), [
      'nodes_unavailable',
      [{ node: 'a', reason: 'gate_host_unhealthy' }, gone],
    ])
  })
})

describe('stopped while it waits', () => {
  const until = async (what: string, signal: AbortSignal, holds: () => boolean) => {
    while (!holds()) {
      assert.ok(!signal.aborted, what)
      await delay(20)
    }
  }

  test('the gate process ends: no live waiter, no lease', async t => {
    const dir = mkdtempSync(join(root, 'stop-'))
    const leases = join(dir, 'pool-leases.json')
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      ...{ HOME: dir, KOVO_STATE_DIR: dir, KOVO_TMPDIR: dir, KOVO_POOL_OFF: '' },
      KOVO_POOL_LEASES_PATH: leases,
      KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
      KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'w1'] }),
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ w1: IDLE_PROBE }),
      KOVO_SSH_BIN: '/bin/false',
    }
    for (const key of ['NODE_TEST_CONTEXT', 'KOVO_JOB_PRIORITY']) delete env[key]
    transactPlacement({
      env,
      jobKind: 'generic',
      select: () => ({ action: 'place', node: 'w1' }),
      lease: () => ({
        ...{ jobKind: 'generic', caller: 'test', pid: process.pid, ttlMs: LIMIT_MS },
        ...{ cores: 64, ramGb: 250, containers: 0 },
      }),
    })
    const lib = pathToFileURL(join(ROOT, 'scripts/lib/post-job-placement.mts')).href
    const program = `
      const { withPostJobPlacement } = await import(${JSON.stringify(lib)})
      const repoRoot = ${JSON.stringify(ROOT)}
      const job = { stream: 's', branch: 'agents/s', localWorktree: repoRoot }
      withPostJobPlacement(job, '${POST_JOB_KIND.gate}', { repoRoot }, p => console.log('RAN', p.where))`
    const args = ['--input-type=module', '-e', program]
    const { child } = spawnDisposable(t, process.execPath, args, {
      ...{ cwd: ROOT, env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let out = ''
    child.stdout?.on('data', c => (out += c))
    child.stderr?.on('data', c => (out += c))
    const ended = new Promise(done => child.on('close', done))
    const waiters = () => fileBoard(join(dir, 'pool-admission-waiters')).list()
    await until(`it waits: ${out}`, t.signal, () => waiters().length === 1)
    child.kill('SIGTERM')
    await ended
    assert.doesNotMatch(out, /RAN/)
    assert.deepEqual(waiters(), [])
    const held = JSON.parse(readFileSync(leases, 'utf8')) as { leases: { jobKind: string }[] }
    assert.deepEqual(
      held.leases.map(l => l.jobKind),
      ['generic'],
    )
  })

  test('a resumed job-done ends with the run that started it', async t => {
    const dir = mkdtempSync(join(root, 'resume-'))
    const [self, started] = [join(dir, 'hook.mjs'), join(dir, 'started')]
    // Blocked like a real wait: no handler of its own ever runs.
    writeFileSync(
      self,
      `import { writeFileSync } from 'node:fs'
writeFileSync(${JSON.stringify(started)}, '')
Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0)`,
    )
    const run = new AbortController()
    t.after(() => run.abort())
    const at = { ctxFile: join(dir, 'ctx.json'), ctxJson: {}, repoRoot: ROOT, self }
    const io = { stderr: { write: () => true }, stop: run.signal }
    const done = runJobDoneHook({ ...at, ...io }, { PATH: process.env.PATH }, [])
    await until('the hook runs', t.signal, () => existsSync(started))
    run.abort()
    assert.equal((await done).signal, 'SIGTERM')
  })
})

describe('the infra-fault retry of a job nothing waits on', () => {
  const [TIP, BASE] = ['a'.repeat(40), 'b'.repeat(40)]
  async function failed(detail: string) {
    const calls: string[] = []
    const env = { HOME: root, KOVO_STATE_DIR: mkdtempSync(join(root, 'dag-')) }
    const act = (name: string) => async () => (calls.push(name), { exit: 0, detail: null })
    const failure: NodeFailure = {
      ...{ exit: 75, detail, branch: 'agents/s', baseSha: BASE, landedOnMainline: false },
      ...{ verdict: null, land: act('land'), resumeJobDone: act('resume') },
    }
    const lines: string[] = []
    const { salvaged } = await onDagNodeFailed('s', failure, {
      nodes: [{ id: 's', dependsOn: [] }],
      runId: () => 'run-1',
      git: args => ({ status: 0, stdout: args[0] === 'rev-list' ? '2' : TIP, stderr: '' }),
      env,
      say: l => void lines.push(l),
    })
    const alerted =
      existsSync(join(env.KOVO_STATE_DIR, DAG_EARLY_FAILURES_FILE)) ||
      lines.some(l => l.includes('DAG_NODE_FAIL_EARLY'))
    return { calls, salvaged, alerted }
  }

  test('it runs once, without the alert meant for waiters', async () => {
    const preflight = await failed(PREFLIGHT_INFRA_FAULT)
    assert.deepEqual(preflight, { calls: ['land'], salvaged: true, alerted: false })
    const deliverable = await failed(DELIVERABLE_CHECK_INFRA_FAULT_DETAIL)
    assert.deepEqual(deliverable, { calls: ['resume'], salvaged: true, alerted: false })
  })
  test('every other failure of such a job is left as it is', async () => {
    for (const detail of ['merge-unsettled', 'merge-failed', 'preflight-review-failed'])
      assert.deepEqual(await failed(detail), { calls: [], salvaged: false, alerted: false })
  })
})
