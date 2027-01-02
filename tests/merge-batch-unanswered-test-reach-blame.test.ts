/**
 * A red gate whose only failing test has an open FLAKY record, on a parked merge host (its registry disables `local`),
 * where the import reach is asked of the pool and nobody answers. pool-op.mts: such an answer is an infrastructure
 * fault, "never blame a branch for it"; so the lone ticket settles GATE_UNAVAILABLE (retried), not GATE_FAILED.
 * Twins: the same ticket lands where the reach is computed, and a ticket that reaches the test is still blamed.
 * A test with a reason to blame keeps the blame beside an unanswered one, and a group is retried whole.
 * Real runMergeBatch (dry run) and real `testReachIn` over a temp git repo; only the gate and the base re-run are fakes.
 * The unanswered reach comes from `runPoolOp` itself: the pool does not serve the temp repo (no node is ever contacted).
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { appendFlakyRows, readFlakyRows } from '../scripts/lib/flaky-test-ledger.mts'
import { testReachIn } from '../scripts/lib/merge-batch-flake-attribution.mts'
import { RETRY_BUDGET, settleRow } from '../scripts/lib/merge-infra-verdict.mts'
import { forceLandFixture, X } from './helpers/force-land-fixture.ts'

const { runMergeBatch } = await import(
  pathToFileURL(resolve(import.meta.dirname, '../scripts/merge-batch.mjs')).href
)

const BRANCH = 'agents/tool'
const FAST_PHASE = 'fast behavioral suites / quarantine / orphan check'
/** The log of a gate whose only failures are `tests`. */
const redGate = (tests: readonly string[]) =>
  `== gate scope\nmode=graph (test)\nScoped fast-test run: 3/3 file(s) selected\n` +
  `Fast-test summary (3s): ${3 - tests.length}/3 files passed, ${tests.length} failed (5/6 cases passed)\n` +
  `\nFailing test files (unlisted failures):\n` +
  tests
    .map(
      f =>
        `  FAIL ${f} (1 unlisted / 3 cases, 12ms) — boom\n` +
        `    - [unlisted] settles the async queue (${f}:9:3)\n`,
    )
    .join('') +
  `\n== phase summary\n  FAIL        9.0s  ${FAST_PHASE}\nworker-gate: FAILED_PHASES=${FAST_PHASE}\n` +
  `\nworker-gate: FAIL (42s)\n`

type Host = 'parked' | 'open'

/** Pins what `hostParked` reads, whatever host runs this test. */
function onHost(t: TestContext, host: Host): void {
  const pins: Record<string, string | undefined> = {
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [{ name: 'local', disabled: host === 'parked' }, 'n1'],
    }),
    KOVO_POOL_REMOTE: undefined,
    KOVO_ALLOW_LOCAL_HEAVY: undefined,
  }
  const put = (key: string, value: string | undefined) => {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  for (const [key, value] of Object.entries(pins)) {
    const before = process.env[key]
    put(key, value)
    t.after(() => put(key, before))
  }
}

interface Batch {
  /** Each ticket's changed files. */
  readonly tickets: Readonly<Record<string, Record<string, string>>>
  readonly failing?: readonly string[]
  /** Failing tests with an open FLAKY record besides `X`. */
  readonly alsoFlaky?: readonly string[]
  readonly xSource?: string
}

/** The settled rows of one batch; every gate of it is red on `failing` (default `X`), which passes on base. */
async function settleBatch(t: TestContext, host: Host, b: Batch) {
  const s = forceLandFixture(t)
  if (b.xSource !== undefined) {
    writeFileSync(join(s.repo, X), b.xSource)
    s.git(s.repo, 'commit', '-qam', 'the flaky test imports the tool')
  }
  for (const [branch, files] of Object.entries(b.tickets)) s.head(branch, files)
  const known = readFlakyRows(s.stateDir).find(r => r.kind === 'flaky_test')!
  appendFlakyRows(
    s.stateDir,
    (b.alsoFlaky ?? []).map(f => ({ ...known, id: `flaky-${f}`, test: f })),
  )
  writeFileSync(s.redLog, redGate(b.failing ?? [X]))
  onHost(t, host)
  const lines: string[] = []
  t.mock.method(process.stderr, 'write', (line: string) => lines.push(String(line)) > 0)
  const summary = await runMergeBatch(
    {
      repo: s.repo,
      branches: Object.keys(b.tickets),
      base: 'main',
      remoteGate: 'off',
      stateDir: s.stateDir,
      opusReview: false,
      dryRun: true,
    },
    {
      gate: async () => ({ ok: false, logPath: s.redLog }),
      smartTriageModel: null,
      kernelReview: () => ({ ok: true }),
      landingChecks: async () => ({ ok: true, reason: '' }),
      skipSync: true,
      rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
      rerunChecksOnBase: async ({ phases }: { phases: readonly string[] }) => ({
        kind: 'conclusive',
        value: { failing: new Map(phases.map(p => [p, false])) },
      }),
    },
  )
  t.mock.restoreAll()
  return { repo: s.repo, summary, log: lines.join('') }
}

/** The settled row of one ticket changing `files`; its gate is red on `X` only and `X` passes on base. */
async function settle(t: TestContext, host: Host, files: Record<string, string>, xSource?: string) {
  const { repo, summary, log } = await settleBatch(t, host, {
    tickets: { [BRANCH]: files },
    xSource,
  })
  const { status, outcome, note } = summary.results[0]!
  return { repo, status, outcome, note, log }
}

const TOOL = { 'scripts/tool.mts': 'export const a = 2\n' }

test('a reach no pool node answered is an infrastructure fault of the gate, never the blame of its ticket', async t => {
  const r = await settle(t, 'parked', TOOL)
  const reach = testReachIn(r.repo)([Object.keys(TOOL)])
  assert.match(reach.kind === 'no_verdict' ? reach.reason : reach.kind, /the pool does not serve/)
  assert.deepEqual(
    [r.status, r.outcome],
    ['GATE_UNAVAILABLE', 'infra_fault'],
    `${r.note}\n${r.log}`,
  )
})

test('twin: the same ticket lands where its reach is computed', async t => {
  const r = await settle(t, 'open', TOOL)
  assert.equal(r.status, 'WOULD_MERGE', `${r.note}\n${r.log}`)
  assert.match(r.log, /FLAKY_UNREACHABLE test=/)
})

test('clean twin: a computed reach that contains the failing test keeps the blame', async t => {
  const r = await settle(
    t,
    'open',
    TOOL,
    "import { a } from '../scripts/tool.mts'\nconsole.log(a)\n",
  )
  assert.deepEqual([r.status, r.outcome], ['GATE_FAILED', 'violation'], `${r.note}\n${r.log}`)
})

test('clean twin: a ticket that edits the failing test is blamed without any reach', async t => {
  const r = await settle(t, 'parked', { [X]: 'export const changed = 1\n' })
  assert.deepEqual([r.status, r.outcome], ['GATE_FAILED', 'violation'], `${r.note}\n${r.log}`)
})

const outcomes = (r: Awaited<ReturnType<typeof settleBatch>>) =>
  r.summary.results.map((x: { branch: string; status: string; outcome: string }) => [
    x.branch,
    x.status,
    x.outcome,
  ])
const BLAMED = ['GATE_FAILED', 'violation']
const RETRIED = ['GATE_UNAVAILABLE', 'infra_fault']

test('a blameable failing test beside an unanswered one keeps the blame', async t => {
  const OTHER = 'tests/tool.test.ts'
  const failing = [X, OTHER]
  const notFlaky = await settleBatch(t, 'parked', { tickets: { [BRANCH]: TOOL }, failing })
  assert.deepEqual(outcomes(notFlaky), [[BRANCH, ...BLAMED]], notFlaky.log)
  // Both are open FLAKY; the ticket edits only the second, and the reach of the first is unanswered.
  const edits = { [BRANCH]: { [OTHER]: 'export const changed = 1\n' } }
  const edited = await settleBatch(t, 'parked', { tickets: edits, failing, alsoFlaky: [OTHER] })
  assert.deepEqual(outcomes(edited), [[BRANCH, ...BLAMED]], edited.log)
  const control = { tickets: { [BRANCH]: TOOL }, failing, alsoFlaky: [OTHER] }
  const both = await settleBatch(t, 'parked', control)
  assert.deepEqual(outcomes(both), [[BRANCH, ...RETRIED]], both.log)
})

test('a group on an unanswered reach is retried whole, within the retry budget of infrastructure faults', async t => {
  const tickets = { 'agents/a': TOOL, 'agents/b': { 'scripts/b.mts': 'export const b = 1\n' } }
  const r = await settleBatch(t, 'parked', { tickets })
  assert.deepEqual(outcomes(r), [
    ['agents/a', ...RETRIED],
    ['agents/b', ...RETRIED],
  ])
  assert.equal(r.summary.gateCalls, 1, 'no split: one gate for the group')
  assert.deepEqual(r.summary.merged, [])
  for (const row of r.summary.results) {
    assert.deepEqual(settleRow(row, 0), { kind: 'infra_retry', infraFaults: 1 })
    assert.equal(settleRow(row, RETRY_BUDGET - 1).kind, 'infra_exhausted')
  }
})

test('a group whose later member edits the failing test splits: only that member is blamed', async t => {
  const tickets = { 'agents/a': TOOL, 'agents/b': { [X]: 'export const changed = 1\n' } }
  const r = await settleBatch(t, 'parked', { tickets })
  assert.deepEqual(
    outcomes(r),
    [
      ['agents/a', ...RETRIED],
      ['agents/b', ...BLAMED],
    ],
    r.log,
  )
  assert.deepEqual(r.summary.merged, [])
})
