/**
 * Unowned post-merge P0s are retried on a timer, not only on landings (P0-UNOWNED-RETRY). The standing consumer's
 * timer (scripts/lib/post-merge-p0-retry-timer.mts) starts one `--dispatch-open` pass while an open P0 nobody live
 * owns is due under its ledger-derived backoff (post-merge-p0-retry-schedule.mts: 3, 6, 12 ... capped at 30 min);
 * past MAX_RECLAIMS the P0 is still retried at that pace, and a live owner is never re-dispatched.
 * Hermetic: temp git repo + state dir; the timer's pass runs the real `dispatchOpenP0s` in-process with an injected
 * dispatcher spawn, and one real-process run of `merge-queue-daemon.mjs --daemon` starts the real pass (stopped by
 * SIGTERM only after its own stderr shows the pass started and its signal handlers installed: no wall-clock race).
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter, once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, writeSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test, type TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import { p0RetryBudgets, p0RetryDelayMs } from '../scripts/lib/post-merge-p0-retry-schedule.mts'
import { createP0RetryTimer, p0RetryRows } from '../scripts/lib/post-merge-p0-retry-timer.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'

const ID = 'pmr-0a1b2c3d4e5f'
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DAEMON = join(ROOT, 'scripts', 'merge-queue-daemon.mjs')
const MIN = 60_000
const PERIOD = 3 * MIN

const gitEnv: NodeJS.ProcessEnv = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
)
function git(repo: string, ...args: string[]): string {
  const id = [
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@example.invalid',
    '-c',
    'commit.gpgsign=false',
  ]
  const r = spawnSync('git', [...id, ...args], { cwd: repo, encoding: 'utf8', env: gitEnv })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
/** A provably dead pid: a reaped child's. */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' })
  assert.ok(r.pid !== undefined && r.pid > 0)
  return r.pid
}

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-retry-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-retry-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  git(repo, 'init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  git(repo, 'commit', '--allow-empty', '-q', '-m', 'finding lands')
  const head = git(repo, 'rev-parse', 'HEAD')
  const finding: ledger.FindingRecord = {
    kind: 'finding',
    id: ID,
    reviewId: 'r1',
    severity: 'P0',
    ruleId: 'R6',
    file: 'src/feature.ts',
    line: 1,
    edge: null,
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: git(repo, 'rev-parse', `${head}^`),
    head,
    status: 'open',
    ts: new Date().toISOString(),
  }
  ledger.appendLedger(ledger.ledgerPath(stateDir), [finding])
  const env = {
    ...process.env,
    [p0.AUTODISPATCH_ENV]: '1',
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: stateDir,
  }
  return { repo, stateDir, finding, env }
}

type Fx = ReturnType<typeof setup>
const rows = (stateDir: string) => ledger.readLedger(ledger.ledgerPath(stateDir)).records
const ownerRows = (stateDir: string) =>
  rows(stateDir).filter(r => r.kind.startsWith('p0_') && 'id' in r && r.id === ID)
const p0Log = (stateDir: string) => readFileSync(ledger.p0LogPath(stateDir), 'utf8')

/** The fix dispatcher: prints its start marker (pid `pid`), or exits 1 before starting. */
function dispatcher(kind: { started: number } | 'fails') {
  return ((_cmd: string, _argv: string[], opts: { stdio: [unknown, number, number] }) => {
    const child = Object.assign(new EventEmitter(), {
      pid: kind === 'fails' ? 900_100 : kind.started,
      unref() {},
    })
    if (kind === 'fails') setImmediate(() => child.emit('exit', 1, null))
    else writeSync(opts.stdio[2], `${p0.START_MARKER}jobs=1 pool=auto\n`)
    return child
  }) as unknown as typeof spawn
}

/** A timer whose `--dispatch-open` pass is the real dispatchOpenPass in-process; `offset` moves its clock. */
function harness(t: TestContext, fx: Fx, live: Set<number>) {
  const clock = { offset: 0 }
  const now = () => Date.now() + clock.offset
  const isAlive = (pid: number) => live.has(pid)
  const passes: string[][] = []
  let fix = dispatcher('fails')
  const dispatchOpen = () =>
    p0.dispatchOpenP0s(
      { repo: fx.repo, stateDir: fx.stateDir, findings: [fx.finding] },
      { env: fx.env, spawn: fix, isAlive, startTimeoutMs: 1_000, pollMs: 5, say: () => {}, now },
    )
  const passSpawn = ((_cmd: string, argv: string[]) => {
    passes.push(argv)
    const child = Object.assign(new EventEmitter(), { pid: 4_242, unref() {} })
    void dispatchOpen().then(
      () => child.emit('exit', 0, null),
      () => child.emit('exit', 1, null),
    )
    return child
  }) as unknown as typeof spawn
  const logs: string[] = []
  const timer = createP0RetryTimer({
    repo: fx.repo,
    stateDir: fx.stateDir,
    env: fx.env,
    log: m => logs.push(m),
    spawn: passSpawn,
    now,
    isAlive,
  })
  t.after(() => timer.stop())
  return {
    clock,
    passes,
    timer,
    dispatchOpen,
    setDispatcher: (s: typeof spawn) => {
      fix = s
    },
  }
}

test('an unowned P0 with a failed start is retried on the next due tick and becomes owned', async t => {
  const fx = setup(t)
  const h = harness(t, fx, new Set([900_001]))
  const [first] = await h.dispatchOpen() // the landing pass: the dispatcher exits before its start marker
  assert.equal(first!.status, 'error')
  await h.timer.tick()
  assert.equal(h.passes.length, 0, 'within the first backoff step: no pass')
  const [row] = p0RetryRows(fx.stateDir, { now: Date.now(), isAlive: () => false, env: fx.env })
  assert.equal(row?.schedule.kind, 'backoff')
  h.clock.offset = PERIOD + 1_000
  h.setDispatcher(dispatcher({ started: 900_001 }))
  await h.timer.tick()
  assert.equal(h.passes.length, 1)
  assert.ok(h.passes[0]!.includes('--dispatch-open'), h.passes[0]!.join(' '))
  assert.equal(ownerRows(fx.stateDir).at(-1)?.kind, 'p0_dispatched')
  const log = p0Log(fx.stateDir)
  assert.match(log, new RegExp(`P0_RETRY id=${ID} attempt=2 next_in=0s claim=unowned pass=started`))
  assert.match(log, new RegExp(`P0_RETRY id=${ID} attempt=2 next_in=0s outcome=owned exit=0`))
  await h.timer.tick()
  assert.equal(h.passes.length, 1, 'owned now: no further pass')
})

test('backoff doubles on repeated start failures and caps at the registered ceiling', async t => {
  const b = p0RetryBudgets({})
  assert.deepEqual(
    [0, 1, 2, 3, 4, 5, 6, 20, 2_000].map(n => p0RetryDelayMs(n, b) / MIN),
    [3, 3, 6, 12, 24, 30, 30, 30, 30],
  )
  // Ledger-derived: two failed timer passes push the third attempt out to 6 minutes.
  const fx = setup(t)
  const h = harness(t, fx, new Set())
  await h.dispatchOpen()
  h.clock.offset = PERIOD + 1_000
  await h.timer.tick()
  assert.equal(h.passes.length, 1)
  assert.equal(ownerRows(fx.stateDir).filter(r => r.kind === 'p0_dispatch_error').length, 2)
  // The 2nd failure is ledgered at wall-clock time, i.e. one period behind this clock: ~3 of its 6 minutes left.
  assert.match(
    p0Log(fx.stateDir),
    /attempt=3 next_in=1[67]\ds outcome=unowned claim=unowned exit=0/,
  )
  h.clock.offset = 5 * MIN
  await h.timer.tick()
  assert.equal(h.passes.length, 1, '5 min after the 2nd failure: still backing off')
  h.clock.offset = 2 * PERIOD + 1_000
  await h.timer.tick()
  assert.equal(h.passes.length, 2, '6 min after the 2nd failure: due')
  // An operator may only lower the cap.
  const low = p0RetryBudgets({ KOVO_P0_RETRY_BACKOFF_CAP_MS: String(10 * MIN) })
  assert.equal(p0RetryDelayMs(9, low), 10 * MIN)
  const high = p0RetryBudgets({ KOVO_P0_RETRY_BACKOFF_CAP_MS: String(600 * MIN) })
  assert.equal(p0RetryDelayMs(9, high), 30 * MIN)
})

test('a P0 past MAX_RECLAIMS backs off instead of parking, then is still retried', async t => {
  const fx = setup(t)
  const { stateDir, pidFile } = p0.p0ClaimPaths(fx.stateDir, ID)
  mkdirSync(stateDir, { recursive: true })
  const [d1, d2] = [deadPid(), deadPid()]
  const ts = new Date().toISOString()
  const stream = p0.p0Stream(ID)
  const log = p0.p0DispatchLogPath(fx.stateDir, ID)
  ledger.appendLedger(ledger.ledgerPath(fx.stateDir), [
    { kind: 'p0_claimed', id: ID, stream, pid: d1, reclaim: false, ts },
    { kind: 'p0_dispatched', logOffset: 0, id: ID, stream, pid: d1, log, ts },
    { kind: 'p0_claimed', id: ID, stream, pid: d2, reclaim: true, ts },
    { kind: 'p0_dispatched', logOffset: 0, id: ID, stream, pid: d2, log, ts },
  ])
  writeFileSync(pidFile, `${d2}\n`)
  assert.equal(ledger.foldLedger(rows(fx.stateDir)).owners.get(ID)?.reclaims, p0.MAX_RECLAIMS)
  const h = harness(t, fx, new Set([900_002]))
  h.setDispatcher(dispatcher({ started: 900_002 }))
  const [landing] = await h.dispatchOpen()
  assert.equal(landing!.status, 'error')
  assert.match(landing!.status === 'error' ? landing!.reason : '', /reclaim budget already spent/)
  assert.match(
    landing!.status === 'error' ? landing!.reason : '',
    /P0_RETRY id=\S+ attempt=1 next_in=1\d\ds/,
  )
  assert.equal(ownerRows(fx.stateDir).length, 4, 'waiting out the backoff ledgers nothing')
  assert.match(
    p0Log(fx.stateDir),
    new RegExp(`POST_MERGE_P0_UNOWNED id=${ID} .*reclaim budget already spent`),
  )
  await h.timer.tick()
  assert.equal(h.passes.length, 0)
  h.clock.offset = PERIOD + 1_000
  await h.timer.tick()
  assert.equal(h.passes.length, 1)
  const claims = ownerRows(fx.stateDir).filter(r => r.kind === 'p0_claimed')
  assert.deepEqual(
    claims.map(r => r.kind === 'p0_claimed' && r.reclaim),
    [false, true, true],
  )
  assert.equal(ownerRows(fx.stateDir).at(-1)?.kind, 'p0_dispatched')
  assert.match(p0Log(fx.stateDir), /attempt=1 next_in=0s outcome=owned/)
})

test('an owned, live P0 is never re-dispatched by the timer', async t => {
  const fx = setup(t)
  const { stateDir, pidFile } = p0.p0ClaimPaths(fx.stateDir, ID)
  mkdirSync(stateDir, { recursive: true })
  const ts = new Date(Date.now() - 10 * 60 * MIN).toISOString()
  const stream = p0.p0Stream(ID)
  ledger.appendLedger(ledger.ledgerPath(fx.stateDir), [
    { kind: 'p0_claimed', id: ID, stream, pid: 900_003, reclaim: false, ts },
    { kind: 'p0_dispatched', logOffset: 0, id: ID, stream, pid: 900_003, log: 'x', ts },
  ])
  writeFileSync(pidFile, '900003\n')
  const h = harness(t, fx, new Set([900_003]))
  for (const offset of [0, PERIOD + 1_000, 120 * MIN]) {
    h.clock.offset = offset
    await h.timer.tick()
  }
  assert.equal(h.passes.length, 0)
  assert.deepEqual(
    p0RetryRows(fx.stateDir, { now: Date.now(), isAlive: () => true, env: fx.env }),
    [],
  )
  assert.equal(ownerRows(fx.stateDir).length, 2)
})

test('real --daemon: the standing consumer starts a real --dispatch-open pass for an unowned P0', async t => {
  const fx = setup(t)
  // A stale checkout refuses the dispatch fast and deterministically (p0BaseAlignment): no real worker is started.
  git(fx.repo, 'checkout', '-q', '-b', 'stale')
  git(fx.repo, 'commit', '--allow-empty', '-q', '-m', 'stale')
  const env = { ...fx.env, KOVO_P0_UNOWNED_RETRY_PERIOD_MS: '200' }
  const argv = [DAEMON, '--daemon', '--interval', '1', '--no-push', '--repo', fx.repo]
  // Its own process group, torn down by t.after even when an assertion throws.
  const { child: daemon } = spawnDisposable(t, process.execPath, argv, {
    env,
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  const exited = once(daemon, 'exit') as Promise<[number | null, NodeJS.Signals | null]>
  let stderr = ''
  const errStream = daemon.stderr
  assert.ok(errStream, 'stderr is piped')
  errStream.setEncoding('utf8')
  const passStarted = new RegExp(
    `P0_RETRY id=${ID} attempt=1 next_in=0s claim=unclaimed pass=started`,
  )
  // The timer settles on the pass's exit, i.e. after the pass ledgered its outcome.
  const settled = new RegExp(
    `P0_RETRY id=${ID} attempt=\\d+ next_in=\\d+s outcome=unowned claim=unowned exit=\\d+`,
  )
  // Event-driven stop, never a wall-clock one: SIGTERM only once the daemon logged `daemon started` (its SIGTERM
  // handler is installed by then) and settled the pass it started, so neither a slow daemon startup nor a slow
  // pass under load races the signal.
  await new Promise<void>((res, rej) => {
    const ready = () => settled.test(stderr) && /daemon started \(queued-only/.test(stderr)
    errStream.on('data', (chunk: string) => {
      stderr += chunk
      if (ready()) res()
    })
    void exited.then(([code, sig]) =>
      rej(new Error(`daemon exited early (${sig ?? code}):\n${stderr}`)),
    )
  })
  daemon.kill('SIGTERM')
  const [code, signal] = await exited
  assert.deepEqual({ code, signal }, { code: 0, signal: null }, stderr)
  assert.match(stderr, /P0_RETRY timer started period=0s/)
  assert.match(stderr, passStarted)
  const err = ownerRows(fx.stateDir).find(x => x.kind === 'p0_dispatch_error')
  assert.match(err && 'reason' in err ? err.reason : '', /^base: .*stale checkout/)
  const status = spawnSync(process.execPath, [DAEMON, '--status', '--repo', fx.repo], {
    encoding: 'utf8',
    env,
    timeout: 15_000,
  })
  assert.equal(status.status, 0, status.stderr)
  // >= 2: each failed pass (the one settled above, plus any later one) adds one to the attempt index.
  const line = new RegExp(
    `p0_retry: +P0_RETRY id=${ID} attempt=(\\d+) next_in=\\d+s claim=unowned`,
  ).exec(status.stdout)
  assert.ok(line && Number(line[1]) >= 2, status.stdout)
})
