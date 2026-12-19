/**
 * Leak-detector SIGTERM + per-kind lease hang policy (FLEET-CPU-OPTIMIZE b), real processes, < 5s:
 *  - a `node` child loading scripts/lib/leak-detector-preload.ts PLUS its own SIGTERM listener still dies within ~2.5s;
 *  - scripts/lib/lease-hang-policy.mts verdicts, the hang-aware run-batch deadline, and pool-leases liveness
 *    (expired leases never survive a live owner PID or process group, with or without a recorded PID start);
 *  - run-batch-leases stops heartbeating (and never re-records) a hung job's lease;
 *  - velocity-watchdog-hung escalates a run-tagged hung `node --test` runner SIGTERM -> SIGKILL, never an untagged one;
 *  - scripts/run-batch.mjs end to end keeps the explicit `--job-timeout-sec` wall-clock kill.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  HANG_LOG_IDLE_MS,
  NODE_TEST_HANG_CEILING_MS,
  armJobDeadline,
  hangCeilingMs,
  hasHangCeiling,
  judgeHang,
  leaseOwnerTreeAlive,
  type DeadlineJob,
} from '../scripts/lib/lease-hang-policy.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import type { SpawnDisposableOptions } from '../src/server/runtime/disposable-handles.ts'
import {
  scanHungTestProcesses,
  type EscalationDeps,
} from '../scripts/lib/velocity-watchdog-hung.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/** No PROGRESS heartbeats: an explicit deadline is a plain wall-clock kill. */
const NO_PROGRESS = { readHeartbeats: () => [], say: () => {} }
const lib = async (f: string) => import(pathToFileURL(join(ROOT, 'scripts', 'lib', f)).href)
const { JOB_PROFILES } = await lib('pool-profiles.mjs')
const { createMemoryLeaseStore, readLeaseSnapshot } = await lib('pool-leases.mjs')
const { createInflightLedger } = await lib('run-batch-leases.mjs')
const PRELOAD = join(ROOT, 'scripts', 'lib', 'leak-detector-preload.ts')
const MIN = 60_000

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'lease-hang-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Child env without the parent's test-runner context (a nested runner would report into ours). */
function childEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => k !== 'NODE_TEST_CONTEXT'),
  )
  delete env.KOVO_RUN_TAG
  delete env.KOVO_POOL_JOB_KIND
  return { ...env, ...extra }
}

const exited = (c: ChildProcess) =>
  new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(r => {
    if (c.exitCode !== null || c.signalCode !== null) r({ code: c.exitCode, signal: c.signalCode })
    else c.once('exit', (code, signal) => r({ code, signal }))
  })

/** Async `spawnSync` stand-in (a disposable process group): resolves with the exit status and captured output. */
function runToExit(t: TestContext, cmd: string, args: string[], opts: SpawnDisposableOptions) {
  return new Promise<{ status: number | null; stdout: string; stderr: string }>((res, rej) => {
    const { child: c } = spawnDisposable(t, cmd, args, {
      ...opts,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    c.stdout!.on('data', d => (stdout += d))
    c.stderr!.on('data', d => (stderr += d))
    c.once('error', rej)
    c.once('close', status => res({ status, stdout, stderr }))
  })
}

async function waitFor(path: string): Promise<void> {
  for (let i = 0; i < 200 && !existsSync(path); i++) await new Promise(r => setTimeout(r, 10))
  assert.ok(existsSync(path), `child never signalled ready (${path})`)
}

/** A test file that installs its own (swallowing) SIGTERM listener, signals READY_FILE, then never settles. */
const SWALLOW_SIGTERM_FIXTURE = `import { test } from 'node:test'
import { writeFileSync } from 'node:fs'
test('hangs ignoring SIGTERM', async () => {
  process.on('SIGTERM', () => {})
  setInterval(() => {}, 60_000)
  writeFileSync(process.env.READY_FILE, 'ready')
  await new Promise(() => {})
})
`

const HUNG_RUNNER_FIXTURE = `import { writeFileSync } from 'node:fs'
process.on('SIGTERM', () => {})
setInterval(() => {}, 60_000)
writeFileSync(process.env.READY_FILE, 'ready')
`

test('hang policy: every pool job kind is classified; unknown kinds fail closed', () => {
  for (const kind of Object.keys(JOB_PROFILES)) {
    const c = hangCeilingMs(kind)
    assert.ok(c === null || c > 0, kind)
  }
  assert.equal(hangCeilingMs('worker-gate'), 45 * MIN)
  assert.equal(hangCeilingMs('coding-worker'), 45 * MIN)
  assert.equal(hangCeilingMs('warm-farm'), null)
  assert.throws(() => hangCeilingMs('mystery'), /unknown job kind/)
  assert.equal(hasHangCeiling('mystery'), false)
  assert.equal(hasHangCeiling('warm-farm'), false)
  assert.equal(hasHangCeiling('merge-gate'), true)
})

test('hang policy: hung only past the ceiling AND with zero log growth for the idle window', () => {
  const base = { ceilingMs: 45 * MIN, startedAtMs: 0 }
  assert.deepEqual(judgeHang({ ...base, ceilingMs: null, nowMs: 99 * MIN, lastOutputMs: 0 }), {
    hung: false,
    reason: 'no_ceiling',
  })
  assert.equal(judgeHang({ ...base, nowMs: 44 * MIN, lastOutputMs: 0 }).hung, false)
  const recent = judgeHang({
    ...base,
    nowMs: 50 * MIN,
    lastOutputMs: 50 * MIN - HANG_LOG_IDLE_MS + 1,
  })
  assert.deepEqual(recent, { hung: false, reason: 'output_recent' })
  const blind = judgeHang({ ...base, nowMs: 99 * MIN, lastOutputMs: null })
  assert.deepEqual(
    blind,
    { hung: false, reason: 'no_output_evidence' },
    'never hung without output evidence',
  )
  const hung = judgeHang({ ...base, nowMs: 50 * MIN, lastOutputMs: 50 * MIN - HANG_LOG_IDLE_MS })
  assert.deepEqual(hung, {
    hung: true,
    ceilingMs: 45 * MIN,
    elapsedMs: 50 * MIN,
    idleMs: HANG_LOG_IDLE_MS,
  })
})

test('run-batch deadline: explicit timeout is wall clock; default kills at the kind ceiling only once idle', t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const dir = scratch(t)
  const log = join(dir, 'job.log')
  writeFileSync(log, 'working\n')
  const start = Date.now()
  let clock = start
  const job = (kind: string): DeadlineJob => ({
    name: kind,
    kind,
    state: 'running',
    startedAt: start,
    logPath: log,
  })

  const explicit = job('worker-gate')
  let fired = 0
  armJobDeadline(
    explicit,
    { timeoutSec: 5, kind: 'worker-gate', progress: NO_PROGRESS },
    () => fired++,
    () => clock,
  )
  t.mock.timers.tick(5000)
  assert.equal(fired, 1)
  assert.equal(explicit.timeoutReason, 'TIMEOUT after 5s')

  const generic = job('generic')
  armJobDeadline(
    generic,
    { timeoutSec: undefined, kind: 'generic', progress: NO_PROGRESS },
    () => fired++,
    () => clock,
  )
  assert.equal(generic.timeoutTimer, undefined, 'no default ceiling for ad-hoc jobs')

  const gate = job('worker-gate')
  armJobDeadline(
    gate,
    { timeoutSec: undefined, kind: 'worker-gate', progress: NO_PROGRESS },
    () => fired++,
    () => clock,
  )
  // At the 45m ceiling the log grew 1m ago: not hung, re-checked when it could next qualify.
  utimesSync(log, new Date(start + 44 * MIN), new Date(start + 44 * MIN))
  clock = start + 45 * MIN
  t.mock.timers.tick(45 * MIN)
  assert.equal(fired, 1, 'a progressing job past its ceiling is not killed')
  clock = start + 59 * MIN
  t.mock.timers.tick(14 * MIN)
  assert.equal(fired, 2, 'killed once its log stayed silent for the idle window')
  assert.match(
    gate.timeoutReason ?? '',
    /^HANG_CEILING kind=worker-gate elapsed=3540s ceiling=2700s log_idle=900s$/,
  )
})

test('pool-leases: an expired lease never survives a live process group; nor a live start-less owner', t => {
  const dir = scratch(t)
  const path = join(dir, 'pool-leases.json')
  const group = spawnDisposable(t, 'sleep', ['30'], { stdio: 'ignore', graceMs: 100 }).child
  const now = Date.now()
  const lease = (id: string, over: Record<string, unknown>) => ({
    id,
    pid: 999_999_999,
    pidStart: null,
    pgid: null,
    caller: 'test',
    node: 'local',
    jobKind: 'generic',
    cores: 1,
    ramGb: 1,
    containers: 0,
    startedAt: now - MIN,
    renewedAt: now - MIN,
    ttlMs: 10 * MIN,
    expiresAt: now + 9 * MIN,
    ...over,
  })
  const leases = [
    lease('expired-live-group', { pgid: group.pid, expiresAt: now - 1 }),
    lease('expired-live-owner', { pid: process.pid, expiresAt: now - 1 }),
    lease('live-group', { pgid: group.pid }),
    lease('live-start-less-owner', { pid: process.pid }),
  ]
  writeFileSync(path, JSON.stringify({ version: 2, leases, lastPlacedAt: {}, gateDemand: null }))
  const ids = readLeaseSnapshot({ path }).leases.map((l: { id: string }) => l.id)
  assert.deepEqual(ids, ['live-group', 'live-start-less-owner'])

  const probes = { signalable: () => true, pidStartTime: () => '42' }
  const base = { pid: 1234, pgid: 5678, expiresAt: 1000 }
  assert.equal(leaseOwnerTreeAlive({ ...base, pidStart: '42' }, 999, probes), true)
  for (const pidStart of ['42', null]) {
    assert.equal(
      leaseOwnerTreeAlive({ ...base, pidStart }, 1000, probes),
      false,
      'TTL lapsed: no probe',
    )
  }
  const pidOnly = { signalable: (x: number) => x > 0, pidStartTime: () => '42' }
  assert.equal(leaseOwnerTreeAlive({ ...base, pidStart: '7' }, 999, pidOnly), false, 'recycled PID')
})

test('run-batch-leases: a hung job stops heartbeating and its pruned lease is never re-recorded', t => {
  t.mock.timers.enable({ apis: ['setInterval'] })
  const dir = scratch(t)
  const store = createMemoryLeaseStore()
  const start = Date.now()
  let clock = start
  const lines: string[] = []
  const ledger = createInflightLedger({
    store,
    now: () => clock,
    stderr: { write: (m: string) => void lines.push(m) },
  })
  const NODE = { name: 'box-a', host: 'box-a', local: false }
  const mkJob = (name: string) => {
    const logPath = join(dir, `${name}.log`)
    writeFileSync(logPath, 'x\n')
    return { name, kind: 'worker-gate', startedAt: start - 50 * MIN, logPath }
  }
  const busy = mkJob('busy')
  const stuck = mkJob('stuck')
  utimesSync(stuck.logPath, new Date(start - 20 * MIN), new Date(start - 20 * MIN))
  const busyLease = ledger.place(busy, { force: NODE }).lease
  const stuckLease = ledger.place(stuck, { force: NODE }).lease
  const ttl: number = stuckLease.ttlMs
  const tick = Math.max(1000, Math.floor(ttl / 3))
  const live = () =>
    readLeaseSnapshot({ store, now: clock }).leases.map((l: { id: string }) => l.id)

  clock += tick
  t.mock.timers.tick(tick)
  assert.match(
    lines.join(''),
    /POOL_LEASE hang-ceiling job=stuck kind=worker-gate elapsed=\d+s ceiling=2700s log_idle=\d+s; heartbeat stopped/,
  )
  assert.doesNotMatch(lines.join(''), /job=busy/)
  // Past the stuck lease's TTL: it lapses and is never re-recorded; the progressing job keeps renewing.
  for (let i = 0; i < 3; i++) {
    utimesSync(busy.logPath, new Date(clock), new Date(clock))
    clock += tick
    t.mock.timers.tick(tick)
  }
  assert.deepEqual(live(), [busyLease.id])
  assert.doesNotMatch(lines.join(''), /POOL_LEASE lost job=stuck|re-record/)
  ledger.remove(busy)
  ledger.remove(stuck)
})

// Real-process cases: each owns its scratch dir and children, so their fixed waits overlap. The mock-timer
// cases above stay outside this group (t.mock.timers replaces the global setTimeout/setInterval).
describe('real processes', { concurrency: true }, () => {
  test('leak preload: a SIGTERM with a test-installed SIGTERM listener still exits within ~2.5s', async t => {
    const dir = scratch(t)
    const fixture = join(dir, 'swallow.mjs')
    writeFileSync(fixture, SWALLOW_SIGTERM_FIXTURE)
    const ready = join(dir, 'ready')
    const { child } = spawnDisposable(t, process.execPath, ['--import', PRELOAD, fixture], {
      env: childEnv({ KOVO_LEAK_DETECT: 'report', READY_FILE: ready }),
      stdio: ['ignore', 'ignore', 'pipe'],
      graceMs: 100,
    })
    let stderr = ''
    child.stderr!.on('data', d => (stderr += d))
    await waitFor(ready)
    const t0 = Date.now()
    child.kill('SIGTERM')
    const res = await exited(child)
    const ms = Date.now() - t0
    assert.equal(res.signal, 'SIGKILL', `killed by the preload fallback (${JSON.stringify(res)})`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'sigterm-preload-fallback',
      ms,
      budgetMs: 2500,
    })
    assert.match(stderr, /\[leak-detector\] SIGTERM with \d+ live tracked handle/)
  })

  test('velocity-watchdog-hung: a run-tagged hung --test runner gets SIGTERM then SIGKILL; untagged is spared', async t => {
    const dir = scratch(t)
    // A SIGTERM-swallowing process whose argv reads as a `node --test` runner (node's own runner exits on SIGTERM).
    const fixture = join(dir, 'hang.mjs')
    writeFileSync(fixture, HUNG_RUNNER_FIXTURE)
    const runner = (name: string, tag: Record<string, string>) => {
      const ready = join(dir, `${name}.ready`)
      const log = join(dir, `${name}.log`)
      const fd = openSync(log, 'a')
      const { child } = spawnDisposable(t, process.execPath, [fixture, '--test'], {
        env: childEnv({ READY_FILE: ready, ...tag }),
        stdio: ['ignore', fd, fd],
        graceMs: 100,
      })
      closeSync(fd)
      return { child, ready, log }
    }
    const tagged = runner('tagged', { KOVO_RUN_TAG: 'hang-policy-test' })
    const untagged = runner('untagged', {})
    await Promise.all([waitFor(tagged.ready), waitFor(untagged.ready)])
    const past = new Date(Date.now() - NODE_TEST_HANG_CEILING_MS)
    for (const r of [tagged, untagged]) utimesSync(r.log, past, past)

    const argsOf = (pid: number) =>
      readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').filter(Boolean).join(' ')
    const row = (pid: number) => `${pid} 1 4000 ${argsOf(pid)}`
    const ps = `${row(tagged.child.pid!)}\n${row(untagged.child.pid!)}\n`
    let clock = Date.now()
    const sent: string[] = []
    const escalation: EscalationDeps = {
      now: () => clock,
      readProc: (pid, file) =>
        existsSync(`/proc/${pid}`) ? readFileSync(`/proc/${pid}/${file}`, 'utf8') : null,
      kill: (pid, sig) => {
        sent.push(`${pid}:${sig}`)
        process.kill(pid, sig)
      },
    }
    const scan = () =>
      scanHungTestProcesses({
        hungTestSec: 600,
        selfPid: process.pid,
        psProbe: () => ps,
        escalation,
      })
    const byPid = (signals: ReturnType<typeof scan>, pid: number) =>
      signals.find(s => s.detail.pid === pid)!.detail

    const first = scan()
    assert.equal(first.length, 2, 'both runners are flagged hung_test_process')
    assert.equal(byPid(first, tagged.child.pid!).escalation?.action, 'sigterm')
    assert.equal(
      byPid(first, untagged.child.pid!).escalation,
      undefined,
      'untagged runner is never signalled',
    )
    await new Promise(r => setTimeout(r, 100))
    assert.equal(
      tagged.child.exitCode ?? tagged.child.signalCode,
      null,
      'the fixture swallows SIGTERM',
    )
    assert.equal(byPid(scan(), tagged.child.pid!).escalation?.action, 'awaiting_grace')
    clock += 10_000
    assert.equal(byPid(scan(), tagged.child.pid!).escalation?.action, 'sigkill')
    assert.equal((await exited(tagged.child)).signal, 'SIGKILL')
    assert.deepEqual(sent, [`${tagged.child.pid}:SIGTERM`, `${tagged.child.pid}:SIGKILL`])
    assert.equal(
      untagged.child.exitCode ?? untagged.child.signalCode,
      null,
      'untagged runner still alive',
    )
  })

  test('run-batch end to end: an explicit --job-timeout-sec stays a wall-clock kill (exit 124)', async t => {
    const dir = scratch(t)
    // Async (never spawnSync): a blocked event loop would stall the sibling SIGTERM timings in this group.
    const r = await runToExit(
      t,
      process.execPath,
      [
        join(ROOT, 'scripts', 'run-batch.mjs'),
        '--pool',
        'off',
        '--job-timeout-sec',
        '1',
        '--log-dir',
        dir,
        '--job',
        'w=sleep 30',
      ],
      { env: childEnv({}), timeout: 10_000 },
    )
    assert.equal(r.status, 124, r.stderr)
    assert.match(r.stdout, /\[run-batch\] TIMEOUT after 1s \(killed\)/)
  })
})
