/**
 * An open FLAKY ledger record waives an N/N base reproduction only while the record is younger than the registered
 * `flakyRedWaiverMaxMs` (run-safety-budgets merge-gate leaf). The record opens at its first flaky row since the last
 * landed fix; later flaky rows never extend it. Past the bound, a test failing N/N on base is MAIN_RED (and locks),
 * never FLAKY forever because its fix stream never landed (or the record came from the flake ledger).
 * Hermetic: real ledger files in a temp state dir, a stubbed base re-run, no git / network (<1s).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createMainRedClassifier, openFlakyTests } from '../scripts/lib/merge-batch-main-red.mts'
import { type FlakyTestRow, appendFlakyRows } from '../scripts/lib/flaky-test-ledger.mts'
import { MERGE_GATE_HANG_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-merge-gate.ts'

const T = 'tests/truly-broken.test.ts'
const CASE = 'returns the row'
const BASE = 'b'.repeat(40)
const MAX_MS = MERGE_GATE_HANG_BUDGETS.flakyRedWaiverMaxMs

function stateDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-flaky-waiver-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const flakyRow = (agoMs: number, origin: FlakyTestRow['origin'] = 'gate_rerun'): FlakyTestRow => ({
  kind: 'flaky_test',
  origin,
  id: `flaky-${agoMs}`,
  test: T,
  cases: [CASE],
  baseSha: BASE,
  fails: 1,
  runs: 3,
  log: '',
  quarantine: 'not-landed',
  ts: new Date(Date.now() - agoMs).toISOString(),
})

/** Classify a gate failing on T whose base re-run fails 3/3, against the ledger in `dir`. */
async function classifyNN(dir: string) {
  const log = join(dir, 'gate.log')
  writeFileSync(
    log,
    `  FAIL ${T} (1 unlisted / 3 cases, 9ms) — boom\n    - [unlisted] ${CASE} (${T}:9:3)\n      expected 1\n`,
  )
  const said: string[] = []
  const c = createMainRedClassifier({
    repo: dir,
    say: l => said.push(l),
    isKernelTest: () => false,
    openFlakyTests: () => openFlakyTests(dir),
    rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
    rerunOnBase: async () => ({ kind: 'conclusive' as const, value: { [T]: [CASE] } }),
  })
  const v = await c.classify({ baseSha: BASE, logPath: log })
  return { mainRed: v.mainRed, flakyOnly: v.flakyOnly, redOn: c.redOn(BASE), said }
}

test('a fresh open FLAKY record still waives an N/N base reproduction (FLAKY, no lock)', async t => {
  const dir = stateDir(t)
  appendFlakyRows(dir, [flakyRow(60_000)])
  assert.deepEqual([...openFlakyTests(dir)], [T])
  const v = await classifyNN(dir)
  assert.deepEqual([v.mainRed, v.flakyOnly, v.redOn], [false, true, []])
})

test('an open FLAKY record older than flakyRedWaiverMaxMs no longer waives: N/N on base is MAIN_RED', async t => {
  const dir = stateDir(t)
  // Opened past the bound; a recent repeat row (flake-ledger origin) must not re-open the waiver window.
  appendFlakyRows(dir, [flakyRow(MAX_MS + 60_000), flakyRow(60_000, 'flake_ledger')])
  assert.deepEqual([...openFlakyTests(dir)], [], 'expired record is not open')
  const v = await classifyNN(dir)
  assert.deepEqual([v.mainRed, v.flakyOnly, v.redOn], [true, false, [T]], v.said.join('\n'))
})

test('a landed fix restarts the window: the first FLAKY row after it opens a fresh record', async t => {
  const dir = stateDir(t)
  appendFlakyRows(dir, [
    flakyRow(MAX_MS + 120_000),
    { kind: 'flaky_fix_landed', test: T, stream: 'fix-flaky-truly-broken', sha: BASE, ts: '' },
    flakyRow(60_000),
  ])
  assert.deepEqual([...openFlakyTests(dir)], [T])
})

test('an unparseable opening timestamp is expired (fail closed: red)', async t => {
  const dir = stateDir(t)
  appendFlakyRows(dir, [{ ...flakyRow(0), ts: 'not-a-date' }])
  assert.deepEqual([...openFlakyTests(dir)], [])
})
