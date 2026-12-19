/**
 * cq-3-merge-gate regression tests (plans/claude_quality.md #3).
 * @live-state: validates the checked-in tests/QUARANTINE.json manual-entry cap
 *
 * Covers:
 *  1. QUARANTINE.json schema, hard cap (`entries.length <= maxQuarantined`), expiry,
 *     duplicate/stale detection, and unquarantinable core gate suites.
 *  2. Recursive orphan-test detection in `scripts/run-fast-tests.sh --check-only`.
 *  3. `tests/v7-dispatch-funnel.test.ts` stays off the deleted v8 dispatchers (`planRoundRobinDispatch`, `FrontierDispatcher`).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { isAutoQuarantineEntry } from '../scripts/test-tiers.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const RUN_FAST_TESTS_SH = join(REPO_ROOT, 'scripts/run-fast-tests.sh')

function runFastCheck(args: string[]) {
  const res = spawnSync('bash', [RUN_FAST_TESTS_SH, '--check-only', '--json', ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    // KOVO_GATE_FULL=1 pins the execution-tier plan to a sweep: these cases assert the quarantine / orphan inventory,
    // never the tier plan. Unpinned, the real-repo check inherits the gate's KOVO_GATE_BASE_REF and, on a diff outside
    // scripts/**, builds the whole-repo test-impact graph (~13 s wall / 23 s CPU idle; past the 55 s file budget under
    // gate load) — the same pin tests/bundle-gate-ci-and-ledger-tooling.test.ts uses.
    env: { ...process.env, KOVO_GATE_FULL: '1' },
  })
  let parsed: Record<string, unknown> | null = null
  try {
    parsed = JSON.parse(res.stdout)
  } catch {
    parsed = null
  }
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr, parsed }
}

function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// ============================================================================
// 1. QUARANTINE.json validation & orphan-test detection
// ============================================================================

test('checked-in tests/QUARANTINE.json passes schema, cap, expiry, and 0-orphan check', () => {
  const res = runFastCheck(['--quarantine', 'tests/QUARANTINE.json'])
  assert.equal(res.status, 0, `expected exit 0, stderr=${res.stderr}, stdout=${res.stdout}`)
  assert.ok(res.parsed, 'expected JSON output')
  assert.equal(res.parsed.ok, true)
  assert.deepEqual(res.parsed.orphans, [])
  assert.ok(Number(res.parsed.discovered) > 300, 'must discover full test suite')
  assert.ok(Number(res.parsed.fast) > 200, 'must execute >200 fast suites')
  // Auto entries retire by expiry and never count against the manual cap (run-fast-tests applies the same rule).
  const entries = (JSON.parse(readFileSync(join(REPO_ROOT, 'tests/QUARANTINE.json'), 'utf8')) as { entries: unknown[] }).entries
  assert.ok(
    entries.filter(e => !isAutoQuarantineEntry(e)).length <= Number(res.parsed.maxQuarantined),
    'manual quarantined entries must not exceed maxQuarantined',
  )
})

test('QUARANTINE.json rejects cap overflow (entries.length > maxQuarantined)', (t) => {
  const dir = makeTempDir(t, 'cq3-qcap-')
  const testsDir = join(dir, 'tests')
  mkdirSync(testsDir, { recursive: true })
  writeFileSync(join(testsDir, 'a.test.ts'), 'export {}\n')
  writeFileSync(join(testsDir, 'b.test.ts'), 'export {}\n')
  const qPath = join(dir, 'QUARANTINE.json')
  writeFileSync(qPath, JSON.stringify({
    maxQuarantined: 1,
    entries: [
      { file: 'tests/a.test.ts', owner: 'team-a', reason: 'known issue 1', expires: '2026-12-31' },
      { file: 'tests/b.test.ts', owner: 'team-b', reason: 'known issue 2', expires: '2026-12-31' },
    ],
  }))

  const res = runFastCheck(['--tests-dir', testsDir, '--quarantine', qPath, '--now', '2026-11-26'])
  assert.notEqual(res.status, 0, 'cap overflow must fail')
  assert.equal(res.parsed?.ok, false)
  const errs = (res.parsed?.errors as string[]) ?? []
  assert.ok(errs.some(e => e.includes('quarantine cap exceeded')), `expected cap error, got: ${errs.join('; ')}`)
})

test('QUARANTINE.json rejects expired entries and missing owner/reason fields', (t) => {
  const dir = makeTempDir(t, 'cq3-qexp-')
  const testsDir = join(dir, 'tests')
  mkdirSync(testsDir, { recursive: true })
  writeFileSync(join(testsDir, 'expired.test.ts'), 'export {}\n')
  writeFileSync(join(testsDir, 'no-owner.test.ts'), 'export {}\n')
  const qPath = join(dir, 'QUARANTINE.json')
  writeFileSync(qPath, JSON.stringify({
    maxQuarantined: 5,
    entries: [
      { file: 'tests/expired.test.ts', owner: 'team-a', reason: 'old failure', expires: '2026-11-01' },
      { file: 'tests/no-owner.test.ts', owner: '', reason: '', expires: '2026-12-31' },
    ],
  }))

  const res = runFastCheck(['--tests-dir', testsDir, '--quarantine', qPath, '--now', '2026-11-26'])
  assert.notEqual(res.status, 0, 'expired / malformed entries must fail')
  const errs = (res.parsed?.errors as string[]) ?? []
  assert.ok(errs.some(e => e.includes('expired quarantine entry')), `expected expiry error, got: ${errs.join('; ')}`)
  assert.ok(errs.some(e => e.includes("missing required non-empty 'owner'")), `expected owner error, got: ${errs.join('; ')}`)
  assert.ok(errs.some(e => e.includes("missing required non-empty 'reason'")), `expected reason error, got: ${errs.join('; ')}`)
})

test('QUARANTINE.json forbids quarantining core gate invariant suites', (t) => {
  const dir = makeTempDir(t, 'cq3-qcore-')
  const testsDir = join(dir, 'tests')
  mkdirSync(testsDir, { recursive: true })
  writeFileSync(join(testsDir, 'v7-dispatch-funnel.test.ts'), 'export {}\n')
  const qPath = join(dir, 'QUARANTINE.json')
  writeFileSync(qPath, JSON.stringify({
    maxQuarantined: 2,
    entries: [
      { file: 'tests/v7-dispatch-funnel.test.ts', owner: 'someone', reason: 'trying to bypass', expires: '2026-12-31' },
    ],
  }))

  const res = runFastCheck(['--tests-dir', testsDir, '--quarantine', qPath, '--now', '2026-11-26'])
  assert.notEqual(res.status, 0)
  const errs = (res.parsed?.errors as string[]) ?? []
  assert.ok(errs.some(e => e.includes('core gate invariant suite') && e.includes('cannot be quarantined')))
})

test('orphan-test check fails when nested *.test.ts is neither fast-run nor categorized', (t) => {
  const dir = makeTempDir(t, 'cq3-orphan-')
  const testsDir = join(dir, 'tests')
  mkdirSync(join(testsDir, 'nested'), { recursive: true })
  writeFileSync(join(testsDir, 'ok.test.ts'), 'export {}\n')
  writeFileSync(join(testsDir, 'nested', 'forgotten.test.ts'), 'export {}\n')

  const res = runFastCheck(['--tests-dir', testsDir])
  assert.notEqual(res.status, 0, 'orphan nested test must fail')
  assert.deepEqual(res.parsed?.orphans, ['tests/nested/forgotten.test.ts'])
  const errs = (res.parsed?.errors as string[]) ?? []
  assert.ok(errs.some(e => e.includes('Orphan test file(s)') && e.includes('tests/nested/forgotten.test.ts')))
})

test('orphan-test check passes when all tests/*.test.ts are top-level or categorized', (t) => {
  const dir = makeTempDir(t, 'cq3-no-orphan-')
  const testsDir = join(dir, 'tests')
  mkdirSync(testsDir, { recursive: true })
  writeFileSync(join(testsDir, 'a.test.ts'), 'export {}\n')
  writeFileSync(join(testsDir, 'b.test.ts'), 'export {}\n')

  const res = runFastCheck(['--tests-dir', testsDir])
  assert.equal(res.status, 0, res.stderr)
  assert.equal(res.parsed?.ok, true)
  assert.equal(res.parsed?.fast, 2)
  assert.deepEqual(res.parsed?.orphans, [])
})

// ============================================================================
// 2. v7-dispatch-funnel.test.ts contract
// ============================================================================

test('tests/v7-dispatch-funnel.test.ts does not reference the deleted v8 frontier dispatchers', () => {
  const src = readFileSync(join(REPO_ROOT, 'tests/v7-dispatch-funnel.test.ts'), 'utf8')
  assert.equal(src.includes('FrontierDispatcher'), false, 'v7-dispatch-funnel must not reference the deleted FrontierDispatcher')
  assert.equal(src.includes('planRoundRobinDispatch'), false, 'v7-dispatch-funnel must not reference dead planRoundRobinDispatch')
})
