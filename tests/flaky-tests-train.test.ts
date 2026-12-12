/**
 * FLAKY-TESTS (rules a/c) in merge-batch: red confirmation reruns each failing test 3x on base.
 *   >= 2/3 fails -> MAIN_RED + main-red.lock;  1/3 on the SAME cases -> FLAKY: one re-gate, and only a passing
 *   re-gate lands (with an auto-quarantine commit and a flaky ledger row);  kernel / critical suites lock red on any
 *   reproduction (never FLAKY / quarantined). A failed gate never lands, and a branch-failing case base never
 *   failed is blamed even when its file is flaky on base (pmr-d0977a38683f / pmr-d57944930564).
 * Plus the remote base re-run adapter (sentinel parsing, unreachable -> local fallback) and the flaky fix dispatch
 * dedupe: one fix worker per test, repeats `owned`, a repeat after the fix lands -> ONE structural ticket line
 * (merge-queue-daemon --status lines come from the flaky ledger).
 * Hermetic: real temp git repos + queue file, injected gate / base re-run / dispatcher spawn.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  createMainRedClassifier,
  failingCasesFromGateLog,
} from '../scripts/lib/merge-batch-main-red.mts'
import {
  BASE_RERUN_SENTINEL,
  makeRemoteRerunOnBase,
  remoteRerunCmd,
} from '../scripts/lib/merge-batch-remote-rerun.mts'
import {
  type FlakyTestRow,
  appendFlakyRows,
  collectFlakyStatus,
  flakyStatusLines,
  flakyStructuralLogPath,
  readFlakyRows,
  recordFlakyFixLandings,
} from '../scripts/lib/flaky-test-ledger.mts'
import { handleFlakyRows } from '../scripts/lib/flaky-test-dispatch.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const queue = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const X = 'tests/sometimes-red.test.ts'
const K = 'tests/sample-oracle.test.ts' // KERNEL_TEST_RE (scripts/test-tiers.ts)
const CASE = 'settles the async queue'
const EMPTY_Q = `${JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }, null, 2)}\n`

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-flaky-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-flaky-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit(
    {
      'README.md': 'base\n',
      'tests/QUARANTINE.json': EMPTY_Q,
      [X]: 'export {}\n',
      [K]: 'export {}\n',
    },
    'base',
  )
  const branch = (name: string) => {
    git('checkout', '-q', '-b', name, 'main')
    commit({ [`${name}.txt`]: name }, `work on ${name}`)
    git('checkout', '-q', 'main')
  }
  const gateLog = (file: string, cases = [CASE], tail = '') => {
    const p = join(stateDir, `gate-${Math.random().toString(36).slice(2)}.log`)
    const listed = cases
      .map(c => `    - [unlisted] ${c} (${file}:9:3)\n      expected 1\n`)
      .join('')
    writeFileSync(
      p,
      `  FAIL ${file} (${cases.length} unlisted / 3 cases, 12ms) — boom\n${listed}FAILED: fast suites\n${tail}`,
    )
    return p
  }
  return { repo, stateDir, git, branch, gateLog, lockFile: join(stateDir, 'main-red.lock') }
}
type Env = ReturnType<typeof setup>

/** Base re-run stub: file fails (naming `cases`) on the listed 1-based run numbers only; `runs()` counts calls. */
function rerunFailingOn(file: string, failRuns: number[], cases = [CASE]) {
  let run = 0
  return Object.assign(
    async () => {
      run += 1
      const value = failRuns.includes(run) ? { [file]: cases } : {}
      return { kind: 'conclusive' as const, value }
    },
    { runs: () => run },
  )
}

/** Gate stub: fails with `logPath()` on the listed 1-based calls only; `calls()` counts gates. */
function gateFailingOn(failCalls: number[], logPath: () => string) {
  let n = 0
  return Object.assign(
    async () => {
      n += 1
      return failCalls.includes(n)
        ? { ok: false, host: 'stub', logPath: logPath() }
        : { ok: true, host: 'stub' }
    },
    { calls: () => n },
  )
}

function fakeDispatcher() {
  const spawned: string[][] = []
  const spawn = (_cmd: string, argv: string[]) => {
    spawned.push(argv)
    const child = Object.assign(new EventEmitter(), { pid: 4242, unref() {} })
    setImmediate(() => child.emit('exit', 0, null))
    return child
  }
  // pid 4242 stands for a live dispatcher; the pool admits every fix worker (pacing has its own test).
  const deps = { spawn, env: {}, startTimeoutMs: 2000, pollMs: 10, ...liveOwnersAmplePool }
  return { spawned, deps }
}

async function runQueued(
  env: Env,
  names: string[],
  gate: unknown,
  rerunOnBase: unknown,
  flakyDispatch: unknown,
) {
  const file = join(env.stateDir, 'merge-train-queue.json')
  for (const n of names) queue.enqueueBranch({ branch: n, sha: env.git('rev-parse', n) }, { file })
  const s = await mb.runQueuedBatch(
    { repo: env.repo, base: 'main', remoteGate: 'off', stateDir: env.stateDir, opusReview: false },
    { gate, rerunOnBase, flakyDispatch, kernelReview: () => ({ ok: true }), skipSync: true },
    { file },
  )
  return {
    s,
    status: (n: string) => s.results.find((r: { branch: string }) => r.branch === n)?.status,
  }
}

test('2/3 base fails: red confirmed -> MAIN_RED, main-red.lock, no landing', async t => {
  const env = setup(t)
  env.branch('b1')
  const base = env.git('rev-parse', 'main')
  const d = fakeDispatcher()
  const r = await runQueued(
    env,
    ['b1'],
    async () => ({ ok: false, host: 'stub', logPath: env.gateLog(X) }),
    rerunFailingOn(X, [1, 3]),
    d.deps,
  )
  assert.equal(r.status('b1'), 'MAIN_RED')
  assert.match(readFileSync(env.lockFile, 'utf8'), new RegExp(`^failed_tests=${X}$`, 'm'))
  assert.equal(env.git('rev-parse', 'main'), base)
  assert.deepEqual(readFlakyRows(env.stateDir), [], 'red is never ledgered FLAKY')
  assert.equal(d.spawned.length, 0)
})

test('1/3 base fails: FLAKY -> passing re-gate lands with a 24h auto-quarantine commit, ledger row, one fix worker', async t => {
  const env = setup(t)
  env.branch('b1')
  const base = env.git('rev-parse', 'main')
  const d = fakeDispatcher()
  const gate = gateFailingOn([1], () => env.gateLog(X))
  const r = await runQueued(env, ['b1'], gate, rerunFailingOn(X, [2]), d.deps)
  assert.equal(r.status('b1'), 'MERGED')
  assert.equal(
    gate.calls(),
    2,
    'the FLAKY-only failure re-gates once; only the passing re-gate lands',
  )
  assert.equal(existsSync(env.lockFile), false, 'FLAKY never locks main')
  const head = env.git('rev-parse', 'main')
  assert.notEqual(head, base)
  assert.match(
    env.git('log', '-1', '--format=%s', head),
    /^test: auto-quarantine FLAKY tests\/sometimes-red\.test\.ts/,
  )
  assert.deepEqual(env.git('diff', '--name-only', `${head}^`, head).split('\n'), [
    'tests/QUARANTINE.json',
  ])
  const q = JSON.parse(env.git('show', `${head}:tests/QUARANTINE.json`))
  assert.equal(q.maxQuarantinedCases, 0, 'manual cap untouched')
  assert.equal(q.entries.length, 1)
  const e = q.entries[0]
  assert.deepEqual([e.file, e.testName, e.ownerStream], [X, CASE, 'fix-flaky-sometimes-red'])
  assert.equal(
    Date.parse(e.autoQuarantine.expiresAt) - Date.parse(e.autoQuarantine.quarantinedAt),
    24 * 3600 * 1000,
  )
  const rows = readFlakyRows(env.stateDir)
  const flaky = rows.filter(x => x.kind === 'flaky_test')
  assert.equal(flaky.length, 1)
  const row = flaky[0] as Extract<(typeof rows)[number], { kind: 'flaky_test' }>
  assert.deepEqual([row.test, row.baseSha, row.fails, row.runs, row.cases], [X, base, 1, 3, [CASE]])
  assert.equal(row.quarantine, `quarantined@${head.slice(0, 12)}`)
  assert.equal(e.autoQuarantine.ledgerRef, `flaky-tests.jsonl#${row.id}`)
  assert.equal(d.spawned.length, 1, 'first flaky row dispatches one fix worker')
  assert.ok(
    d.spawned[0].includes('fix-flaky-sometimes-red') && d.spawned[0].includes('p1'),
    d.spawned[0].join(' '),
  )
  assert.ok(rows.some(x => x.kind === 'flaky_dispatched' && x.pid === 4242))
})

test('kernel suite reproducing 1/3 on base locks red (never FLAKY, never auto-quarantined)', async t => {
  const env = setup(t)
  const c = createMainRedClassifier({
    repo: env.repo,
    say: () => {},
    isKernelTest: f => f === K,
    rerunOnBase: rerunFailingOn(K, [3]),
  })
  const v = await c.classify({ baseSha: 'a'.repeat(40), logPath: env.gateLog(K) })
  assert.deepEqual([v.mainRed, v.flakyOnly, v.flaky.length], [true, false, 0])
  assert.deepEqual(c.redOn('a'.repeat(40)), [K])
  const plain = createMainRedClassifier({
    repo: env.repo,
    say: () => {},
    isKernelTest: () => false,
    rerunOnBase: rerunFailingOn(X, [3]),
  })
  const p = await plain.classify({ baseSha: 'a'.repeat(40), logPath: env.gateLog(X) })
  assert.deepEqual(
    [p.mainRed, p.flakyOnly, p.flaky.map(h => [h.test, h.fails, h.runs])],
    [false, true, [[X, 1, 3]]],
  )
  assert.deepEqual(plain.redOn('a'.repeat(40)), [])
})

test('gate log case parser names only real unlisted cases per FAIL block; placeholders are incomplete', () => {
  const log =
    `  FAIL ${X} (2 unlisted / 3 cases, 1ms) — x\n    - [unlisted] a case (x.ts:1:1)\n      diag\n` +
    `    - [unlisted] <timeout>\n  FAIL ${K} (1 unlisted) — y\n    - [unlisted] (paren) name\nother\n    - [unlisted] stray\n`
  assert.deepEqual(
    [...failingCasesFromGateLog(log)],
    [
      [X, { cases: ['a case'], complete: false }],
      [K, { cases: ['(paren) name'], complete: true }],
    ],
  )
})

test('FLAKY-only failure beside a non-test phase failure never lands: the re-gate fails too -> GATE_FAILED', async t => {
  const env = setup(t)
  env.branch('b1')
  const base = env.git('rev-parse', 'main')
  const d = fakeDispatcher()
  const tsc = 'FAILED: typecheck (tsc --noEmit --incremental)\nworker-gate: FAIL (9s)\n'
  const gate = gateFailingOn([1, 2], () => env.gateLog(X, [CASE], tsc))
  const rerun = rerunFailingOn(X, [2])
  const r = await runQueued(env, ['b1'], gate, rerun, d.deps)
  assert.equal(r.status('b1'), 'GATE_FAILED')
  assert.equal(gate.calls(), 2, 'one re-gate, then the normal blame path')
  assert.equal(rerun.runs(), 3, 'the re-gate reuses the per-base memo')
  assert.equal(env.git('rev-parse', 'main'), base, 'a failed gate never moves main')
  assert.equal(existsSync(env.lockFile), false)
})

test('case-level FLAKY: a branch case base never failed is blamed even though its file is flaky on base', async t => {
  const env = setup(t)
  const sha = 'c'.repeat(40)
  const rerun = rerunFailingOn(X, [2], ['flaky case A'])
  const c = createMainRedClassifier({
    repo: env.repo,
    say: () => {},
    isKernelTest: () => false,
    rerunOnBase: rerun,
  })
  const broken = await c.classify({ baseSha: sha, logPath: env.gateLog(X, ['branch case B']) })
  assert.deepEqual([broken.mainRed, broken.flakyOnly, broken.inconclusive], [false, false, false])
  assert.deepEqual(
    broken.flaky.map(h => [h.test, h.cases]),
    [[X, ['flaky case A']]],
    'the hit (and its quarantine) carries the BASE-observed case, never the branch case',
  )
  const mixed = await c.classify({
    baseSha: sha,
    logPath: env.gateLog(X, ['flaky case A', 'branch case B']),
  })
  assert.equal(mixed.flakyOnly, false, 'the memoized base tally needs every branch case')
  const same = await c.classify({ baseSha: sha, logPath: env.gateLog(X, ['flaky case A']) })
  assert.equal(same.flakyOnly, true)
  assert.equal(rerun.runs(), 3, 'memo: one 3-run confirmation per base')
  const truncated = join(env.stateDir, 'truncated.log')
  writeFileSync(
    truncated,
    `  FAIL ${X} (2 unlisted / 3 cases, 1ms) — x\n    - [unlisted] flaky case A\n`,
  )
  assert.equal(
    (await c.classify({ baseSha: sha, logPath: truncated })).flakyOnly,
    false,
    'unlisted case: fail closed',
  )
})

test('case-level FLAKY end to end: branch breaking case B beside base-flaky case A is GATE_FAILED, no re-gate', async t => {
  const env = setup(t)
  env.branch('b1')
  const base = env.git('rev-parse', 'main')
  const gate = gateFailingOn([1, 2], () => env.gateLog(X, ['branch case B']))
  const r = await runQueued(
    env,
    ['b1'],
    gate,
    rerunFailingOn(X, [2], ['flaky case A']),
    fakeDispatcher().deps,
  )
  assert.equal(r.status('b1'), 'GATE_FAILED')
  assert.equal(gate.calls(), 1)
  assert.equal(env.git('rev-parse', 'main'), base)
  const q = JSON.parse(env.git('show', 'main:tests/QUARANTINE.json'))
  assert.deepEqual(q.entries, [], 'the branch regression is never quarantined')
})

test('remote base re-run: sentinel parse, killed run inconclusive, unreachable -> local fallback', async () => {
  assert.match(
    remoteRerunCmd([X]),
    /run-fast-tests\.sh --files 'tests\/sometimes-red\.test\.ts' 2>&1; echo "KOVO_BASE_RERUN_EXIT=\$\?"; exit 0$/,
  )
  const replies: Array<{ out: string; exitCode: number }> = [
    {
      out: `TEST_FAIL ${X}: 1 of 2 test(s) failed: ${CASE}\n${BASE_RERUN_SENTINEL}1\n`,
      exitCode: 0,
    },
    { out: `${BASE_RERUN_SENTINEL}137\n`, exitCode: 0 },
    { out: '', exitCode: 75 },
  ]
  let local = 0
  const rerun = makeRemoteRerunOnBase({
    pickHosts: async () => ['local', 'worker-1'],
    exists: () => true,
    say: () => {},
    local: async () => {
      local += 1
      return { kind: 'conclusive', value: {} }
    },
    runRemoteJob: async req => {
      assert.equal(req.host, 'worker-1')
      const r = replies.shift() as { out: string; exitCode: number }
      req.stdout.write(r.out)
      return { ok: r.exitCode === 0, exitCode: r.exitCode }
    },
  })
  const req = { repo: '/r', baseSha: 'b'.repeat(40), files: [X] }
  assert.deepEqual(await rerun(req), { kind: 'conclusive', value: { [X]: [CASE] } })
  assert.equal((await rerun(req)).kind, 'inconclusive')
  assert.deepEqual(await rerun(req), { kind: 'conclusive', value: {} })
  assert.equal(local, 1)
})

const liveOwnersAmplePool = {
  isAlive: () => true,
  headroom: async (wanted: number) => ({ slots: wanted, reason: '' }),
}

function fakeSpawn() {
  const calls: string[][] = []
  const spawn = (_c: string, argv: string[]) => {
    calls.push(argv)
    const child = Object.assign(new EventEmitter(), { pid: 777, unref() {} })
    setImmediate(() => child.emit('exit', 0, null))
    return child
  }
  return { calls, spawn }
}

test('dispatch dedupe: one fix worker per test; repeat after the fix lands -> one structural ticket line', async t => {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-flaky-d-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const s = fakeSpawn()
  const deps = {
    env: {},
    spawn: s.spawn as never,
    startTimeoutMs: 2000,
    pollMs: 10,
    say: () => {},
    now: () => new Date(),
    ...liveOwnersAmplePool,
  }
  let n = 0
  const flaky = (): FlakyTestRow => {
    n += 1
    const row: FlakyTestRow = {
      kind: 'flaky_test',
      origin: 'gate_rerun',
      id: `r${n}`,
      test: X,
      cases: ['c1'],
      baseSha: 'b'.repeat(40),
      fails: 1,
      runs: 3,
      log: '/x.log',
      quarantine: 'quarantined@abc',
      ts: new Date(Date.now() + n).toISOString(),
    }
    appendFlakyRows(stateDir, [row])
    return row
  }
  const ctx = { repo: ROOT, stateDir, baseSha: 'HEAD' }
  assert.deepEqual(
    (await handleFlakyRows(ctx, [flaky()], deps)).map(o => o.action),
    ['dispatch'],
  )
  assert.deepEqual(
    (await handleFlakyRows(ctx, [flaky()], deps)).map(o => o.action),
    ['owned'],
  )
  assert.equal(s.calls.length, 1)
  assert.ok(
    readFileSync(
      join(stateDir, 'flaky-dispatch', 'fix-flaky-sometimes-red.prompt.md'),
      'utf8',
    ).includes('1/3'),
  )
  assert.deepEqual(
    recordFlakyFixLandings(stateDir, ['agents/fix-flaky-sometimes-red'], 'f'.repeat(40)),
    [X],
  )
  assert.deepEqual(
    (await handleFlakyRows(ctx, [flaky()], deps)).map(o => o.action),
    ['structural'],
  )
  assert.deepEqual(
    (await handleFlakyRows(ctx, [flaky()], deps)).map(o => o.action),
    ['structural_open'],
  )
  assert.equal(s.calls.length, 1, 'never a second worker')
  const tickets = readFileSync(flakyStructuralLogPath(stateDir), 'utf8').trim().split('\n')
  assert.equal(tickets.length, 1)
  assert.match(
    tickets[0],
    /FLAKY_STRUCTURAL test=tests\/sometimes-red\.test\.ts fixed_by=ffffffffffff repeat=r3 /,
  )
  const lines = flakyStatusLines(collectFlakyStatus(stateDir)).join('\n')
  assert.match(lines, /flaky_tests: +1/)
  assert.match(
    lines,
    /tests\/sometimes-red\.test\.ts x4 .*fails=1\/3 .*owner=fix-flaky-sometimes-red fix_landed=ffffffff STRUCTURAL/,
  )
  assert.equal(readFlakyRows(stateDir).filter(r => r.kind === 'flaky_dispatched').length, 1)
})
