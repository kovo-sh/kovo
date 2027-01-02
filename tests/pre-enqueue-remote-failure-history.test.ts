/**
 * A pre-enqueue check that selects its tests on a pool node promotes the train's recorded gate failures: the coordinator
 * resolves them from its own state (`resolveSentGateFailures`) and sends the test names as `--gate-failures`. The node
 * side is the real plan CLI (alone, and as the child of the `--checks` overlap) and the real unsharded `tree` CLI in a
 * git checkout. The node's own state always holds another failure (NODE_ONLY), which must never be promoted.
 * The placed coordinator's half (both commands carry the argument) is in infra-git-faults-beyond-train.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { SentGateFailures } from '../scripts/lib/gate-failure-history.mts'
import {
  gateFailureArgs,
  gateFailureShellArgs,
  gateFailureSource,
  resolveSentGateFailures,
} from '../scripts/lib/pre-enqueue-gate-failures.mts'
import { PLAN_MARKER, parsePlanLine } from '../scripts/lib/pre-enqueue-plan-overlap.mts'
import { parseTreeResult, RESULT_MARKER } from '../scripts/lib/pre-enqueue-tree-result.mts'

const ROOT = resolve(import.meta.dirname, '..')
const PLAN_REL = 'scripts/lib/pre-enqueue-remote-plan.mts'
const TREE_REL = 'scripts/lib/pre-enqueue-check.mts'
const LEDGER = 'merge-train-failure-classes.json'
const QUEUE = 'merge-train-queue.json'
const CHANGED = 'scripts/lib/a.mts'
const VIA = 'scripts/lib/b.mts'
/** Two hops from the change and over the budget, so only a promotion runs them. */
const [OVERLAP, RECENT, ONCE, OWN, NODE_ONLY] = [
  'overlap',
  'recent',
  'once',
  'own',
  'node-only',
].map(n => `tests/far-${n}.test.ts`)
const UNRELATED = 'tests/unrelated.test.ts'
const PASS = "import test from 'node:test'\ntest('ok', () => {})\n"
/** Directly affected suites that fill the budget (an untimed suite is estimated at 1 s); enough that the plan shards. */
const NEAR = Array.from({ length: 45 }, (_, i) => `tests/near-${i}.test.ts`)
const BUDGET_MS = String(NEAR.length * 1000)
/** The runner stand-in: every listed suite passes. */
const RUNNER = `#!/usr/bin/env bash
node -e '
const files = require("node:fs").readFileSync(".kovo/pre-enqueue-tests.txt", "utf8").split("\\n").filter(Boolean)
const ms = file => file.includes("near-1.") ? 27501 : 27500
console.log(JSON.stringify({ ok: true, files: files.map(file => ({ file, ok: true, ms: ms(file), limitMs: 55000, loadPerCore: 0.5 })), failedFiles: [], staleEntries: [], ledgerDrift: [] }))
'
`

const failed = (branch: string, tests: readonly string[]) => ({
  branch,
  sha: 'a'.repeat(40),
  status: 'GATE_FAILED',
  at: new Date(Date.now() - 60_000).toISOString(),
  logPath: null,
  classes: tests.map(file => ({ key: file, label: 'any', files: [file], test: file })),
})
const ledger = (...observations: readonly unknown[]) => ({ observations, filed: [] })

describe('recorded gate failures sent to a pool node', () => {
  let dir = ''
  let wt = ''
  let main = ''
  let tip = ''
  let nodeState = ''
  const write = (root: string, rel: string, body: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  const git = (...args: string[]): string => {
    const ident = ['-c', 'user.name=t', '-c', 'user.email=t@t']
    const r = spawnSync('git', ['-C', wt, ...ident, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const state = (files: Readonly<Record<string, unknown>>): string => {
    const s = mkdtempSync(join(dir, 'state-'))
    for (const [f, body] of Object.entries(files))
      write(s, f, typeof body === 'string' ? body : JSON.stringify(body))
    return s
  }
  before(() => {
    dir = mkdtempSync(join(tmpdir(), 'pre-enqueue-history-'))
    wt = join(dir, 'repo')
    write(wt, CHANGED, 'export const a = 1\n')
    write(wt, VIA, "import { a } from './a.mts'\nexport const b = a\n")
    write(wt, 'scripts/run-fast-tests.sh', RUNNER)
    chmodSync(join(wt, 'scripts/run-fast-tests.sh'), 0o755)
    for (const t of NEAR) write(wt, t, `import '../${CHANGED}'\n${PASS}`)
    for (const t of [OVERLAP, RECENT, ONCE, OWN, NODE_ONLY])
      write(wt, t, `import '../${VIA}'\n${PASS}`)
    write(wt, UNRELATED, PASS)
    git('init', '-q', '-b', 'main')
    git('add', '.')
    git('commit', '-qm', 'base')
    main = git('rev-parse', 'HEAD')
    git('switch', '-qc', 'agents/mine')
    write(wt, CHANGED, 'export const a = 2\n')
    git('commit', '-qam', 'change')
    tip = git('rev-parse', 'HEAD')
    nodeState = state({
      [LEDGER]: ledger(failed('agents/node', [NODE_ONLY]), failed('agents/node-b', [NODE_ONLY])),
    })
  })
  after(() => rmSync(dir, { recursive: true, force: true }))

  /** The train host's state: an overlapping open failure, and recent failures of this stream and of another. */
  const trainState = () =>
    state({
      [QUEUE]: {
        entries: [
          {
            branch: 'agents/earlier',
            state: 'failed',
            failure: {
              status: 'GATE_FAILED',
              sha: tip,
              failedMainSha: main,
              failedTests: [OVERLAP],
            },
          },
        ],
      },
      [LEDGER]: ledger(
        failed('agents/mine', [OWN]),
        failed('agents/mine-r2', [OWN]),
        failed('agents/other', [RECENT, UNRELATED, ONCE]),
        failed('agents/another', [RECENT, UNRELATED]),
      ),
    })
  const resolveFor = (s: string, branch = 'agents/mine') =>
    resolveSentGateFailures(wt, { KOVO_STATE_DIR: s }, branch, [CHANGED])
  const node = (cli: string, args: readonly string[], ownState = nodeState) => {
    const { NODE_TEST_CONTEXT: _ctx, ...base } = process.env
    const env = {
      ...base,
      KOVO_POOL_REMOTE: '1',
      KOVO_STATE_DIR: ownState,
      KOVO_CACHE_DIR: join(dir, 'cache'),
      KOVO_FAST_TEST_JOBS: '1',
      KOVO_FAST_TEST_TIMINGS: 'off',
      KOVO_PREFLIGHT_TEST_BUDGET_MS: BUDGET_MS,
    }
    return spawnSync(process.execPath, [cli, ...args], { cwd: wt, env, encoding: 'utf8' })
  }
  const range = () => ['--main', main, '--tip', tip]
  const planOf = (stdout: string) => {
    const line = stdout.split('\n').find(l => l.startsWith(PLAN_MARKER))
    assert.ok(line, stdout)
    const parsed = parsePlanLine(line.slice(PLAN_MARKER.length))
    assert.ok(typeof parsed !== 'string' && parsed.plan, line)
    return parsed.plan
  }
  const runPlan = (args: readonly string[], ownState?: string) => {
    const r = node(join(ROOT, PLAN_REL), [...range(), ...args], ownState)
    assert.equal(r.status, 0, r.stdout + r.stderr)
    return planOf(r.stdout)
  }
  /** The sent failures are promoted and counted; own-stream, unreachable and node-local ones are not. */
  const assertPromoted = (tests: readonly string[], selection: string) => {
    assert.ok(tests.includes(OVERLAP) && tests.includes(RECENT), selection)
    for (const absent of [ONCE, OWN, NODE_ONLY, UNRELATED])
      assert.ok(!tests.includes(absent), selection)
    assert.match(
      selection,
      /; 1 promoted from recorded gate failures, 1 must-run from recent .*, 0\/1 budgeted from recent/,
    )
  }

  test('the coordinator leaves out the checked stream by name, whatever its own HEAD is, and sends names only', () => {
    const sent = resolveFor(trainState())
    const expected = {
      kind: 'sent',
      overlap: [OVERLAP],
      recent: [RECENT, UNRELATED],
      recentOnce: [ONCE],
      unreadable: 0,
    }
    assert.deepEqual(sent, expected)
    // HEAD is agents/mine: a check of another branch still counts agents/mine as another stream.
    assert.deepEqual(resolveFor(trainState(), 'agents/other-r3').recentOnce, [
      OWN,
      RECENT,
      UNRELATED,
    ])
    const wire = gateFailureShellArgs(sent)
    for (const leak of ['agents/', dir, tip]) assert.ok(!wire.includes(leak), wire)
    assert.deepEqual(gateFailureSource(gateFailureArgs(sent)), sent)
  })

  test('sharded plan: the node promotes the sent names, alone and as the overlap child', () => {
    const args = gateFailureArgs(resolveFor(trainState()))
    const plan = runPlan(args)
    assertPromoted(plan.tests, plan.selection)

    // `--checks` spawns its two children from the checkout: the real plan CLI and a passing checks stand-in.
    try {
      symlinkSync(join(ROOT, PLAN_REL), join(wt, PLAN_REL))
      const argvFile = join(dir, 'checks-argv.json')
      write(
        wt,
        TREE_REL,
        `import { writeFileSync } from 'node:fs'\nwriteFileSync(${JSON.stringify(argvFile)}, JSON.stringify(process.argv.slice(2)))\n`,
      )
      const overlapped = runPlan(['--checks', ...args])
      assertPromoted(overlapped.tests, overlapped.selection)
      const checksArgv = JSON.parse(readFileSync(argvFile, 'utf8'))
      assert.deepEqual(checksArgv, ['tree', ...range(), '--checks-only'])
    } finally {
      for (const f of [PLAN_REL, TREE_REL]) rmSync(join(wt, f), { force: true })
    }
  })

  test('an open gate failure of the branch itself: the plan names the tests over its budget too', () => {
    const failure = { status: 'GATE_FAILED', sha: tip, failedMainSha: main, failedTests: [OWN] }
    const planFor = (branch: string) => {
      const train = state({ [QUEUE]: { entries: [{ branch, state: 'failed', failure }] } })
      return runPlan(gateFailureArgs(resolveFor(train)))
    }
    const own = planFor('agents/mine')
    assert.deepEqual(own.extra?.toSorted(), [OVERLAP, RECENT, ONCE, NODE_ONLY].toSorted())
    // The same failure of another branch promotes its test, and nothing more.
    const other = planFor('agents/earlier')
    assert.equal(other.extra, undefined)
    assert.deepEqual(own.tests, other.tests)
  })

  test('unsharded tree: the node runs the sent names', () => {
    const args = gateFailureArgs(resolveFor(trainState()))
    const r = node(join(ROOT, TREE_REL), ['tree', ...range(), ...args])
    const line = r.stdout.split('\n').find(l => l.startsWith(RESULT_MARKER))
    assert.equal(r.status, 0, r.stdout + r.stderr)
    const result = parseTreeResult(line?.slice(RESULT_MARKER.length) ?? '')
    assert.ok(result?.ok, r.stdout)
    assertPromoted(result.ran ?? [], result.selection)
    // Its receipt names the files over half of the limit the runner reported, whoever changed them.
    const over = { file: 'tests/near-1.test.ts', ms: 27501, limitMs: 55000, loadPerCore: 0.5 }
    assert.deepEqual(result.slowTests, [over])
  })

  test('a malformed or unsafe argument is a usage error on every node path, never an empty history', () => {
    const body = (over: object) =>
      JSON.stringify({ overlap: [], recent: [], recentOnce: [], unreadable: 0, ...over })
    const bad = [
      [],
      ['{ torn'],
      ['null'],
      [body({ recent: undefined })],
      [body({ overlap: 'tests/a.test.ts' })],
      [body({ recentOnce: 'tests/a.test.ts' })],
      [body({ recentOnce: ['tests/../../x.test.ts'] })],
      [body({ unreadable: -1 })],
      [body({ ownGateFailed: 'yes' })],
      [body({ recent: ['tests/../../x.test.ts'] })],
      [body({ overlap: ["tests/a'; id;.test.ts"] })],
    ]
    for (const value of bad)
      assert.equal(gateFailureSource(['--gate-failures', ...value]), null, String(value))
    const unsafe = ['--gate-failures', body({ recent: ['/etc/x.test.ts'] })]
    for (const [cli, args] of [
      [PLAN_REL, range()],
      [PLAN_REL, [...range(), '--checks']],
      [TREE_REL, ['tree', ...range()]],
    ] as const) {
      const r = node(join(ROOT, cli), [...args, ...unsafe])
      assert.equal(r.status, 2, r.stdout + r.stderr)
      assert.match(r.stdout, /^usage: .*--gate-failures <json>/)
      assert.ok(!r.stdout.includes(PLAN_MARKER) && !r.stdout.includes(RESULT_MARKER), r.stdout)
    }
  })

  test('what the coordinator cannot read, or cannot send, shows up in the selection line', () => {
    const torn = resolveFor(state({ [LEDGER]: '{ torn', [QUEUE]: '{ torn' }))
    assert.deepEqual(torn, { kind: 'sent', overlap: [], recent: [], recentOnce: [], unreadable: 2 })
    assert.match(
      runPlan(gateFailureArgs(torn)).selection,
      /0\/0 budgeted from recent .* \(2 unreadable record\(s\)\)/,
    )
    // One unusable recorded name is counted; it never turns every check into a usage error.
    const odd = state({ [LEDGER]: ledger(failed('agents/other', ['tests/a b.test.ts', RECENT])) })
    const sent: SentGateFailures = {
      kind: 'sent',
      overlap: [],
      recent: [],
      recentOnce: [RECENT],
      unreadable: 1,
    }
    assert.deepEqual(resolveFor(odd), sent)
  })

  test('without the argument a host reads its own state; with no state the selection is the budgeted one', () => {
    const own = runPlan([])
    assert.ok(own.tests.includes(NODE_ONLY), own.selection)
    const none = runPlan([], state({}))
    assert.deepEqual(none.tests.toSorted(), NEAR.toSorted())
    assert.match(none.selection, /; 0 promoted from recorded gate failures, 0 must-run from recent/)
  })

  test('a coordinator older than `recentOnce` sends every recent failure as must-run', () => {
    const old = ['--gate-failures', JSON.stringify({ overlap: [], recent: [ONCE], unreadable: 0 })]
    const expected = { kind: 'sent', overlap: [], recent: [ONCE], recentOnce: [], unreadable: 0 }
    assert.deepEqual(gateFailureSource(old), expected)
    const plan = runPlan(old)
    assert.ok(plan.tests.includes(ONCE), plan.selection)
  })
})
