/**
 * The pre-enqueue check runs a test that failed the merge gates of two or more other streams in the last 24 hours when the
 * change can affect it, and budgets one that failed a single other stream (`gate-failure-history.mts` `recent` /
 * `recentOnce`, `preflight-test-select.ts`). Every case goes through the real ledger
 * file and a real git repo: a fixture checkout on `agents/mine`, whose diff is `scripts/lib/a.mts`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import {
  NO_GATE_FAILURE_HISTORY,
  readGateFailureHistory,
} from '../scripts/lib/gate-failure-history.mts'
import { resolveSentGateFailures } from '../scripts/lib/pre-enqueue-gate-failures.mts'
import { fileRepeatFailureClasses } from '../scripts/lib/merge-train-failure-classes.mts'
import {
  selectGatePreflightTests,
  type PreflightTestSelection,
} from '../scripts/lib/preflight-test-select.ts'

const PREFLIGHT = resolve(import.meta.dirname, '../scripts/lib/preflight-test-select.ts')
const LEDGER = 'merge-train-failure-classes.json'
const HOUR_MS = 60 * 60 * 1000
const CHANGE = ['scripts/lib/a.mts']
const [NEAR, FAR] = ['tests/near.test.ts', 'tests/z-far.test.ts']
const [WALKER, REPO_GUARD] = ['tests/walker.test.ts', 'tests/walks-root.test.ts']
const UNRELATED = 'tests/unrelated.test.ts'
const PASS = "import test from 'node:test'\ntest('ok', () => {})\n"
const FILES: Readonly<Record<string, string>> = {
  'scripts/lib/a.mts': 'export const a = 1\n',
  'scripts/lib/b.mts': "import { a } from './a.mts'\nexport const b = a\n",
  [NEAR]: `import '../scripts/lib/a.mts'\n${PASS}`,
  [FAR]: `import '../scripts/lib/b.mts'\n${PASS}`,
  [WALKER]: `import { readdirSync } from 'node:fs'\nexport const w = readdirSync('scripts/lib')\n${PASS}`,
  [REPO_GUARD]:
    "import { readdirSync } from 'node:fs'\nimport { join } from 'node:path'\nimport test from 'node:test'\n" +
    "const ROOT = join(import.meta.dirname, '..')\n" +
    "test('walk', () => { readdirSync(ROOT, { recursive: true }) })\n",
  [UNRELATED]: PASS,
}

function write(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content)
}

const ago = (hours: number): string => new Date(Date.now() - hours * HOUR_MS).toISOString()

/** One ledger observation of a GATE_FAILED ticket whose gate failed `tests`. */
const failed = (branch: string, tests: readonly string[], hours = 1) => ({
  branch,
  sha: 'a'.repeat(40),
  status: 'GATE_FAILED',
  at: ago(hours),
  logPath: null,
  classes: tests.map(file => ({ key: file, label: 'any', files: [file], test: file })),
})

/** The same failures on two streams: must-run. */
const failedTwice = (tests: readonly string[]) => [
  failed('agents/other', tests),
  failed('agents/another', tests),
]

describe('recent gate failures of other branches (fixture repo)', () => {
  let dir = ''
  let root = ''
  const git = (...args: string[]): string => {
    const ident = ['-c', 'user.name=t', '-c', 'user.email=t@t']
    const r = spawnSync('git', ['-C', root, ...ident, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  before(() => {
    dir = mkdtempSync(join(tmpdir(), 'preflight-recent-'))
    root = join(dir, 'repo')
    for (const [file, body] of Object.entries(FILES)) write(root, file, body)
    git('init', '-q', '-b', 'main')
    git('add', '.')
    git('commit', '-qm', 'base')
    git('switch', '-qc', 'agents/mine')
    write(root, 'scripts/lib/a.mts', 'export const a = 2\n')
    git('commit', '-qam', 'change')
  })
  after(() => rmSync(dir, { recursive: true, force: true }))

  const stateWith = (t: TestContext, files: Readonly<Record<string, unknown>>): string => {
    const state = mkdtempSync(join(dir, 'state-'))
    t.after(() => rmSync(state, { recursive: true, force: true }))
    for (const [file, body] of Object.entries(files))
      write(state, file, typeof body === 'string' ? body : JSON.stringify(body))
    return state
  }
  // Unknown suites cost 1 s each (no timing seed): one job and a 1 ms budget defer every budgeted suite.
  const envFor = (state: string, budgetMs: number) => ({
    KOVO_STATE_DIR: state,
    KOVO_CACHE_DIR: join(dir, 'cache'),
    KOVO_FAST_TEST_JOBS: '1',
    KOVO_FAST_TEST_TIMINGS: 'off',
    KOVO_PREFLIGHT_TEST_BUDGET_MS: String(budgetMs),
  })
  const select = (state: string, budgetMs = 1): PreflightTestSelection => {
    const env = envFor(state, budgetMs)
    return selectGatePreflightTests(root, CHANGE, env, readGateFailureHistory(root, env))
  }
  const withLedger = (t: TestContext, observations: readonly unknown[], budgetMs = 1) =>
    select(stateWith(t, { [LEDGER]: { observations, filed: [] } }), budgetMs)

  test('a directory-walking guard and an over-budget closure test are promoted', t => {
    const base = withLedger(t, [])
    assert.ok(base.deferredTests.includes(FAR), base.reason)
    assert.ok(![...base.selectedTests, ...base.deferredTests].includes(WALKER), base.reason)

    const sel = withLedger(t, failedTwice([WALKER, FAR]))
    assert.ok(sel.selectedTests.includes(WALKER), sel.reason)
    assert.ok(sel.selectedTests.includes(FAR), sel.reason)
    assert.match(
      sel.reason,
      /; 0 promoted from recorded gate failures, 2 must-run from recent failures of 2\+ other branches, 0\/0 budgeted/,
    )
  })

  test('a repo-wide guard is promoted; a test the change cannot reach is not', t => {
    const sel = withLedger(t, failedTwice([REPO_GUARD, UNRELATED, 'tests/gone.test.ts']))
    assert.ok(sel.selectedTests.includes(REPO_GUARD), sel.reason)
    for (const absent of [UNRELATED, 'tests/gone.test.ts'])
      assert.ok(![...sel.selectedTests, ...sel.deferredTests].includes(absent), sel.reason)
    assert.match(sel.reason, /, 1 must-run from recent failures of 2\+ other branches,/)
  })

  test('the same stream and its rebuilds are not another branch; a shared failure still counts', t => {
    const own = [failed('agents/mine', [FAR]), failed('agents/mine-r2', [FAR])]
    assert.ok(withLedger(t, own).deferredTests.includes(FAR))
    // The own stream never counts toward the two.
    const one = withLedger(t, [...own, failed('agents/mine-too', [FAR])])
    assert.ok(one.deferredTests.includes(FAR), one.reason)
    const shared = withLedger(t, [...own, ...failedTwice([FAR])])
    assert.ok(shared.selectedTests.includes(FAR), shared.reason)
  })

  test('one other stream: budgeted ahead of same-hop suites, deferred when the budget is full', t => {
    const once = [failed('agents/other', [WALKER, REPO_GUARD, FAR])]
    const full = withLedger(t, once)
    assert.deepEqual(full.selectedTests, [])
    assert.deepEqual(full.deferredTests, [WALKER, REPO_GUARD, NEAR, FAR])
    assert.match(full.reason, /, 0 must-run from .*, 0\/3 budgeted from recent failures of 1 other/)
    const partial = withLedger(t, once, 2500)
    assert.deepEqual(partial.selectedTests, [WALKER, REPO_GUARD])
    assert.deepEqual(partial.deferredTests, [NEAR, FAR])
    assert.match(partial.reason, /, 2\/3 budgeted from recent failures of 1 other branch selected$/)
  })

  test('streams are counted, not retries or rebuilds of one branch', t => {
    const retries = ['agents/other', 'agents/other', 'agents/other-r2', 'agents/other-v3']
    const sel = withLedger(
      t,
      retries.map((branch, i) => failed(branch, [FAR], i + 1)),
    )
    assert.ok(sel.deferredTests.includes(FAR), sel.reason)
    assert.match(sel.reason, /, 0\/1 budgeted from/)
  })

  test("the branch's own open gate failure stays must-run", t => {
    const [sha, failedMainSha] = [git('rev-parse', 'agents/mine'), git('rev-parse', 'main')]
    const failure = { status: 'GATE_FAILED', sha, failedMainSha, failedTests: [FAR] }
    const own = { branch: 'agents/mine', state: 'failed', updatedAt: ago(1), failure }
    const observations = [failed('agents/mine', [FAR]), failed('agents/other', [FAR])]
    const sel = select(
      stateWith(t, {
        'merge-train-queue.json': { entries: [own] },
        [LEDGER]: { observations, filed: [] },
      }),
    )
    assert.ok(sel.selectedTests.includes(FAR), sel.reason)
    assert.match(sel.reason, /; 1 promoted from recorded gate failures, 0 must-run from .*, 0\/0/)
  })

  test('an open gate failure of its own stream marks the history of a branch, no other one does', t => {
    const ticket = (branch: string, over: object = {}) => ({
      ...{ branch, state: 'failed', updatedAt: ago(1) },
      failure: { status: 'GATE_FAILED', failedTests: [FAR] },
      ...over,
    })
    const marked = (...entries: readonly object[]) => {
      const state = stateWith(t, { 'merge-train-queue.json': { entries } })
      return resolveSentGateFailures(root, envFor(state, 1), 'agents/mine', CHANGE).ownGateFailed
    }
    assert.equal(marked(ticket('agents/mine')), true)
    assert.equal(marked(ticket('agents/renamed', { stream: 'mine' })), true)
    assert.equal(marked(), undefined)
    assert.equal(marked(ticket('agents/other')), undefined)
    assert.equal(marked(ticket('agents/mine', { state: 'queued' })), undefined)
    assert.equal(marked(ticket('agents/mine', { state: 'landed' })), undefined)
    const conflict = { failure: { status: 'CONFLICT_DEFERRED' } }
    assert.equal(marked(ticket('agents/mine', conflict)), undefined)
    const landed = { branch: 'agents/renamed', stream: 'mine', state: 'landed', updatedAt: ago(0) }
    assert.equal(marked(ticket('agents/mine'), landed), undefined)
  })

  test('the detached pre-enqueue merge of the branch still knows its own stream', t => {
    const [main, tip] = [git('rev-parse', 'main'), git('rev-parse', 'agents/mine')]
    const tree = git('rev-parse', `${tip}^{tree}`)
    const merged = git('commit-tree', tree, '-p', main, '-p', tip, '-m', 'pre-enqueue merge')
    git('switch', '-q', '--detach', merged)
    try {
      assert.ok(withLedger(t, [failed('agents/mine', [FAR])]).deferredTests.includes(FAR))
      assert.ok(withLedger(t, failedTwice([FAR])).selectedTests.includes(FAR))
    } finally {
      git('switch', '-q', 'agents/mine')
    }
  })

  test('a failure older than the window, or of a ticket no gate failed, does not count', t => {
    const conflict = { ...failed('agents/other', [FAR]), status: 'CONFLICT_DEFERRED' }
    const sel = withLedger(t, [
      failed('agents/old', [FAR], 25),
      conflict,
      failed('agents/x', [FAR]),
    ])
    assert.ok(sel.deferredTests.includes(FAR), sel.reason)
  })

  test('a failure whose branch has since landed still counts (the overlap rule drops it)', t => {
    const landed = { branch: 'agents/other', state: 'landed', updatedAt: ago(0) }
    const state = stateWith(t, {
      'merge-train-queue.json': { entries: [landed] },
      [LEDGER]: { observations: failedTwice([FAR]), filed: [] },
    })
    const sel = select(state)
    assert.ok(sel.selectedTests.includes(FAR), sel.reason)
    assert.match(sel.reason, /; 0 promoted from recorded gate failures, 1 must-run from recent/)
  })

  test('a missing ledger is empty; a malformed one is unreadable and leaves the selection as it was', t => {
    const missing = stateWith(t, {})
    assert.deepEqual(readGateFailureHistory(root, envFor(missing, 1)), NO_GATE_FAILURE_HISTORY)
    const plain = select(missing)
    for (const body of [
      '{ torn',
      'null',
      { observations: {} },
      { observations: [{}], filed: [] },
    ]) {
      const sel = select(stateWith(t, { [LEDGER]: body }))
      assert.equal(sel.mode, 'scoped')
      assert.deepEqual(sel.selectedTests, plain.selectedTests)
      assert.deepEqual(sel.deferredTests, plain.deferredTests)
      assert.match(sel.reason, /, 0\/0 budgeted from .* \(1 unreadable record/)
    }
  })

  test('old-format rows name their test only in the label', t => {
    const old = (label: string, file: string) => ({ key: label, label, files: [file] })
    const row = {
      ...failed('agents/other', []),
      classes: [
        old(`status="GATE_FAILED" message="x" test=${JSON.stringify(FAR)}`, FAR),
        old('status="GATE_FAILED" checks=check-unwired', 'scripts/check-unwired.ts'),
      ],
    }
    const state = stateWith(t, { [LEDGER]: { observations: [row], filed: [] } })
    const history = readGateFailureHistory(root, envFor(state, 1))
    assert.ok(history.kind === 'local')
    assert.deepEqual(history.recent, [{ branch: 'agents/other', test: FAR }])
  })

  test('the real sweep writes rows the selection reads', t => {
    const state = stateWith(t, {})
    const entry = {
      branch: 'agents/other',
      stream: 'other',
      sha: 'b'.repeat(40),
      state: 'failed',
      status: 'GATE_FAILED',
      updatedAt: ago(1),
      reason: `fast behavioral suites failed: ${WALKER}`,
    }
    type Sweep = Parameters<typeof fileRepeatFailureClasses>[0]
    fileRepeatFailureClasses({
      queue: { entries: [entry] } as unknown as Sweep['queue'],
      repo: root,
      stateDir: state,
      env: { KOVO_STATE_DIR: state },
      nowMs: Date.now(),
      say: () => {},
    })
    const { observations } = JSON.parse(readFileSync(join(state, LEDGER), 'utf8'))
    assert.equal(observations[0].classes[0].test, WALKER)
    const sel = select(state, 3500)
    assert.ok(sel.selectedTests.includes(WALKER), sel.reason)
  })

  test("the promoted tests' time does not push other tests out of the budget", t => {
    // 1.5 s fits exactly one 1 s closure suite.
    const base = withLedger(t, [], 1500)
    assert.deepEqual([base.selectedTests, base.deferredTests], [[NEAR], [FAR]])
    const sel = withLedger(t, failedTwice([WALKER, REPO_GUARD]), 1500)
    assert.deepEqual(sel.selectedTests, [WALKER, REPO_GUARD, NEAR])
    assert.deepEqual(sel.deferredTests, [FAR])
  })

  test('the selector CLI reads the same ledger', t => {
    const state = stateWith(t, {
      [LEDGER]: { observations: failedTwice([WALKER, REPO_GUARD]), filed: [] },
    })
    const args = [PREFLIGHT, '--root', root, '--changed', CHANGE.join(',')]
    const env = { ...process.env, ...envFor(state, 1) }
    const r = spawnSync(process.execPath, args, { encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
    const sel = JSON.parse(r.stdout) as PreflightTestSelection
    // REPO_GUARD needs the repo-guard scan, which imports the selector module back.
    for (const file of [WALKER, REPO_GUARD]) assert.ok(sel.selectedTests.includes(file), sel.reason)
  })
})
