/**
 * R3-06 regression tests (`plans/claude_quality_3.md` §6):
 *  1. `scripts/test-tiers.ts` backlog owner resolution (`parseStreamBacklog`, `isLiveBacklogOwner`)
 *     and explicit verdict-entry classification (`isExplicitVerdictQuarantineEntry`).
 *  2. `checkQuarantineManifest` (`scripts/test-tiers.ts`, run by `scripts/run-fast-tests.sh`) hardened quarantine
 *     rules, in process over tiny fixtures plus one real-process `--check-only --json` contract run:
 *     - forbids ANY `expires` increase on existing entries vs previous snapshot;
 *     - requires every kernel/critical entry's `ownerStream` to resolve to a live (`ready`/`active`)
 *       row in the host-local stream backlog (rejects invented, completed, or blocked owners);
 *     - rejects quarantining kernel verdict assertions (`assertionKind: 'verdict'`, `[verdict]` /
 *       `verdict:` / `@verdict` names, new `verdict_fp_guard`/`verdict_tp_loss` entries, and
 *       `maxKernelVerdictQuarantinedCases` cap growth), including `@kernel`-tagged suites.
 *     - the case cap only ratchets down (floor 0) and binds the entry count; repealed `autoQuarantine` entries fail.
 *  3. Real `tests/QUARANTINE.json` invariants (in process, no full-repo script spawn): 0 provider-redaction quarantined entries,
 *     the zero case cap (no tooling auto-quarantine) and kernel verdict cap 0, and the full quarantine check.
 *  4. `scripts/check-test-shape.ts` AST detection and monotone downward baseline ratchet.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  analyzeTestFileShape,
  scanTestShape,
} from '../scripts/check-test-shape.ts'
import {
  checkQuarantineManifest,
  CORE_GATE_INVARIANT_TESTS,
  discoverTestFiles,
  getLiveBacklogOwners,
  isExplicitVerdictQuarantineEntry,
  isKernelVerdictTriageClass,
  isLiveBacklogOwner,
  isProviderRedactionTestFile,
  parseStreamBacklog,
  parseTierSpecs,
} from '../scripts/test-tiers.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const RUN_FAST_TESTS_SH = join(REPO_ROOT, 'scripts/run-fast-tests.sh')

function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const TODAY_FIXTURE = '2026-11-26'

/**
 * In-process `checkQuarantineManifest` over a `--tests-dir` fixture: the exact rule engine `run-fast-tests.sh` runs,
 * minus the bash/node spawn (no git baseline, no repo walk).
 */
function checkFixture(dir: string, quarantine: string, prev: string, backlogPath: string, forbidKernelVerdicts = false) {
  const testsDirAbs = join(dir, 'tests')
  return checkQuarantineManifest({
    repoRoot: dir,
    quarantinePath: quarantine,
    testsDir: { kind: 'custom', arg: testsDirAbs, abs: testsDirAbs },
    backlog: { kind: 'file', rel: backlogPath },
    baseline: { kind: 'file', path: prev },
    forbidKernelVerdicts,
    today: TODAY_FIXTURE,
    excluded: new Map(),
    discovered: new Set(discoverTestFiles(testsDirAbs)),
  })
}

/** One entry for the non-kernel `tests/sample-tool.test.ts`; the expiry-ratchet fixtures differ only in `expires`. */
function writeSampleQuarantine(dir: string, name: string, expires: string): string {
  const path = join(dir, name)
  writeFileSync(path, JSON.stringify({
    version: 2,
    maxQuarantinedCases: 1,
    maxKernelVerdictQuarantinedCases: 0,
    entries: [
      {
        file: 'tests/sample-tool.test.ts',
        testName: 'prose assertion only',
        ownerStream: 'fix-flaky-sample-tool',
        reason: 'reason prose mismatch',
        expires,
      },
    ],
  }))
  return path
}

/** Tiny `--tests-dir` fixture: one kernel-path suite, one `@kernel`-tagged suite, one plain suite, and a backlog. */
function writeRulesFixture(t: { after: (fn: () => void) => void }) {
  const dir = makeTempDir(t, 'r306-rules-')
  mkdirSync(join(dir, 'tests'), { recursive: true })
  writeFileSync(join(dir, 'tests/sample-tool.test.ts'), 'export {}\n')
  writeFileSync(join(dir, 'tests/sample-oracle.test.ts'), 'export {}\n')
  writeFileSync(join(dir, 'tests/custom-tagged.test.ts'), '// @kernel\nexport {}\n')
  const backlogPath = join(dir, 'STREAM-BACKLOG.md')
  writeFileSync(backlogPath, [
    '- [ ] `triage-kernel-live` — Live row | status: active | lease: `tests/sample-oracle.test.ts` | deps: - | stream: `agents/triage-kernel-live`',
    '- [ ] `triage-kernel-sample` — Sample row | status: ready | lease: `tests/sample-oracle.test.ts` | deps: - | stream: -',
    '- [x] `triage-kernel-completed` — Done row | stream: `agents/triage-kernel-completed`',
  ].join('\n') + '\n')
  return { dir, backlogPath }
}

/** Violates the owner, verdict, and verdict-cap rules at once (prev snapshot: empty, caps 5 / 0). */
function writeBadOwnerVerdictQuarantine(dir: string): { prevQ: string; badQ: string } {
  const prevQ = join(dir, 'QUARANTINE.prev.json')
  writeFileSync(prevQ, JSON.stringify({ version: 2, maxQuarantinedCases: 5, maxKernelVerdictQuarantinedCases: 0, entries: [] }))
  const badQ = join(dir, 'QUARANTINE.bad.json')
  const entry = (file: string, testName: string, ownerStream: string, extra: Record<string, string> = {}) =>
    ({ file, testName, ownerStream, triageClass: 'reason_only', reason: 'drift', expires: '2026-12-05', ...extra })
  writeFileSync(badQ, JSON.stringify({
    version: 2,
    maxQuarantinedCases: 5,
    maxKernelVerdictQuarantinedCases: 1,
    entries: [
      entry('tests/sample-oracle.test.ts', 'prose case with invented owner', 'triage-kernel-invented'),
      entry('tests/custom-tagged.test.ts', 'tagged kernel case with completed owner', 'triage-kernel-completed'),
      entry('tests/sample-oracle.test.ts', 'C-7 [verdict]: explicit verdict test', 'triage-kernel-live', { assertionKind: 'verdict' }),
      entry('tests/sample-oracle.test.ts', 'brand new kernel verdict failure', 'triage-kernel-live', { triageClass: 'verdict_tp_loss' }),
    ],
  }))
  return { prevQ, badQ }
}

function assertOwnerVerdictErrors(errs: readonly string[]): void {
  const all = errs.join('; ')
  assert.ok(errs.some(e => e.includes('triage-kernel-invented') && e.includes('does not resolve to a live')), `missing invented owner error: ${all}`)
  assert.ok(errs.some(e => e.includes('custom-tagged.test.ts') && e.includes('triage-kernel-completed')), `missing @kernel completed owner error: ${all}`)
  assert.ok(errs.some(e => e.includes('C-7 [verdict]') && e.includes('cannot be quarantined')), `missing explicit verdict error: ${all}`)
  assert.ok(
    errs.some(e => e.includes('brand new kernel verdict failure') && e.includes('verdict_tp_loss') && e.includes('cannot be quarantined')),
    `missing new verdict_tp_loss error: ${all}`,
  )
  assert.ok(errs.some(e => e.includes('kernel verdict quarantine cap grew')), `missing verdict cap growth error: ${all}`)
  assert.ok(errs.some(e => e.includes('maxKernelVerdictQuarantinedCases must be 0')), `missing verdict cap 0 error: ${all}`)
}

// ============================================================================
// 1. Stream-backlog owner resolution & verdict helpers (scripts/test-tiers.ts)
// ============================================================================

test('R3-06: parseStreamBacklog and isLiveBacklogOwner accept ready/active rows and reject blocked/completed/invented owners', () => {
  assert.ok(CORE_GATE_INVARIANT_TESTS.includes('tests/r3-06-quarantine.test.ts'))

  const sampleMd = [
    '# Stream backlog',
    '- [ ] `triage-kernel-alpha` — Triage alpha | status: ready | lease: `tests/alpha-oracle.test.ts` | deps: - | stream: `agents/triage-kernel-alpha`',
    '- [ ] `triage-kernel-beta` — Triage beta | status: active | lease: `tests/beta-oracle.test.ts` | deps: - | stream: `swarm/beta-active`',
    '- [ ] `triage-kernel-blocked` — Blocked item | status: blocked | lease: `tests/blocked.test.ts` | deps: `X` | stream: -',
    '- [x] `triage-kernel-done` (`abc1234`) — Done item | stream: `agents/triage-kernel-done`',
  ].join('\n')

  const rows = parseStreamBacklog(sampleMd)
  assert.equal(rows.length, 4)
  const live = getLiveBacklogOwners(rows)
  assert.equal(live.has('triage-kernel-alpha'), true)
  assert.equal(live.has('triage-kernel-beta'), true)
  assert.equal(live.has('beta-active'), true)
  assert.equal(live.has('triage-kernel-blocked'), false)
  assert.equal(live.has('triage-kernel-done'), false)

  assert.equal(isLiveBacklogOwner('triage-kernel-alpha', rows), true)
  assert.equal(isLiveBacklogOwner('triage-kernel-beta', rows), true)
  assert.equal(isLiveBacklogOwner('triage-kernel-blocked', rows), false)
  assert.equal(isLiveBacklogOwner('triage-kernel-done', rows), false)
  assert.equal(isLiveBacklogOwner('triage-kernel-invented', rows), false)
  assert.equal(isLiveBacklogOwner('v7-triage', rows), false)

  assert.equal(isExplicitVerdictQuarantineEntry({ testName: 'C-7 [verdict]: rejects echo', assertionKind: 'prose' }), true)
  assert.equal(isExplicitVerdictQuarantineEntry({ testName: 'verdict: confirms BOLA' }), true)
  assert.equal(isExplicitVerdictQuarantineEntry({ testName: 'ordinary name', assertionKind: 'verdict' }), true)
  assert.equal(isExplicitVerdictQuarantineEntry({ testName: 'ordinary prose name', assertionKind: 'prose' }), false)

  assert.equal(isKernelVerdictTriageClass('verdict_fp_guard'), true)
  assert.equal(isKernelVerdictTriageClass('verdict_tp_loss'), true)
  assert.equal(isKernelVerdictTriageClass('reason_only'), false)
  assert.equal(isKernelVerdictTriageClass('environment_or_harness'), false)
})

// ============================================================================
// 2. Hardened quarantine enforcement (scripts/test-tiers.ts checkQuarantineManifest, run by run-fast-tests.sh)
// ============================================================================

test('R3-06: quarantine check forbids expires extensions while allowing staggered earlier expiries', (t) => {
  const { dir, backlogPath } = writeRulesFixture(t)
  const prevQ = writeSampleQuarantine(dir, 'QUARANTINE.prev.json', '2026-12-06')
  // Extended expiry (2026-12-06 -> 2026-12-09) MUST fail; staggered earlier expiry (-> 2026-12-04) MUST pass.
  const extended = checkFixture(dir, writeSampleQuarantine(dir, 'QUARANTINE.extended.json', '2026-12-09'), prevQ, backlogPath)
  assert.ok(
    extended.errors.some(e => e.includes('quarantine expiry extended') && e.includes('2026-12-06 -> 2026-12-09')),
    `expected expiry-extension error, got: ${extended.errors.join('; ')}`,
  )
  const earlier = checkFixture(dir, writeSampleQuarantine(dir, 'QUARANTINE.earlier.json', '2026-12-04'), prevQ, backlogPath)
  assert.deepEqual(earlier.errors, [], 'staggering expiry earlier should pass')
  assert.equal(earlier.kernelQuarantinedCases, 0)
  assert.equal(earlier.earliestExpiry, '2026-12-04')
  assert.deepEqual([...(earlier.quarantinedByFile.get('tests/sample-tool.test.ts')?.keys() ?? [])], ['prose assertion only'])
})

test('R3-06: quarantine check rejects invented/completed kernel owners and kernel verdict quarantine entries (including @kernel tagged suites)', (t) => {
  const { dir, backlogPath } = writeRulesFixture(t)
  const { prevQ, badQ } = writeBadOwnerVerdictQuarantine(dir)
  const res = checkFixture(dir, badQ, prevQ, backlogPath)
  assertOwnerVerdictErrors(res.errors)
  assert.equal(res.kernelVerdictQuarantinedCases, 1)
  // --forbid-kernel-verdicts rejects even a verdict entry the previous snapshot already carried.
  const carried = checkFixture(dir, badQ, badQ, backlogPath, true)
  assert.ok(carried.errors.some(e => e.includes('brand new kernel verdict failure') && e.includes('cannot be quarantined')), carried.errors.join('; '))
})

test('R3-06: quarantine check ratchets the case cap from 0, binds the entry count, and rejects autoQuarantine entries', (t) => {
  const { dir, backlogPath } = writeRulesFixture(t)
  const zeroQ = join(dir, 'QUARANTINE.zero.json')
  writeFileSync(zeroQ, JSON.stringify({ version: 2, maxQuarantinedCases: 0, maxKernelVerdictQuarantinedCases: 0, entries: [] }))
  assert.deepEqual(checkFixture(dir, zeroQ, zeroQ, backlogPath).errors, [], 'the empty zero-cap manifest passes')
  // Raising the cap above a 0 baseline fails even for a plain suite: there is no tooling ceiling to grow into.
  const grown = checkFixture(dir, writeSampleQuarantine(dir, 'QUARANTINE.grown.json', '2026-12-04'), zeroQ, backlogPath)
  assert.ok(grown.errors.some(e => e.includes('quarantine cap grew (1 > 0')), grown.errors.join('; '))
  const auto = join(dir, 'QUARANTINE.auto.json')
  const autoBlock = { kind: 'flaky', quarantinedAt: '2026-11-26T00:00:00Z', expiresAt: '2026-11-27T00:00:00Z', ledgerRef: 'x#1' }
  const sample = { file: 'tests/sample-tool.test.ts', ownerStream: 'fix-flaky-sample-tool', reason: 'flaky', expires: '2026-11-27' }
  writeFileSync(auto, JSON.stringify({
    version: 2,
    maxQuarantinedCases: 1,
    maxKernelVerdictQuarantinedCases: 0,
    entries: [{ ...sample, testName: 'auto case', autoQuarantine: autoBlock }, { ...sample, testName: 'over the cap' }],
  }))
  const res = checkFixture(dir, auto, auto, backlogPath)
  assert.ok(res.errors.some(e => e.includes("entries[0] carries a repealed 'autoQuarantine' block")), res.errors.join('; '))
  assert.ok(res.errors.some(e => e.includes('quarantine cap exceeded (2 entries > maxQuarantinedCases=1)')), res.errors.join('; '))
})

test('R3-06: run-fast-tests.sh --check-only --json wires the quarantine check end to end (tiny isolated fixture)', async (t) => {
  const { dir, backlogPath } = writeRulesFixture(t)
  const { prevQ, badQ } = writeBadOwnerVerdictQuarantine(dir)
  const okQ = writeSampleQuarantine(dir, 'QUARANTINE.ok.json', '2026-12-04')
  // Isolated HOME / state / TMPDIR / compile cache: the script reads nothing host-global for --check-only.
  const home = join(dir, 'home')
  const tmp = join(dir, 'tmp')
  mkdirSync(home)
  mkdirSync(tmp)
  const env = {
    ...process.env,
    PATH: `${dirname(process.execPath)}:${process.env.PATH ?? ''}`,
    HOME: home,
    KOVO_STATE_DIR: join(dir, 'state'),
    TMPDIR: tmp,
    KOVO_FAST_TEST_COMPILE_CACHE: join(dir, 'compile-cache'),
  }
  const run = async (quarantine: string) => {
    const args = ['--check-only', '--json', '--tests-dir', join(dir, 'tests'), '--quarantine', quarantine]
    args.push('--prev-quarantine', prevQ, '--backlog', backlogPath, '--now', TODAY_FIXTURE)
    const res = await spawnAsync(t, 'bash', [RUN_FAST_TESTS_SH, ...args], { cwd: REPO_ROOT, env, signal: t.signal })
    return { status: res.status, out: `${res.stdout} ${res.stderr}`, json: JSON.parse(res.stdout) as { ok: boolean; errors?: string[] } }
  }
  const [bad, ok] = await Promise.all([run(badQ), run(okQ)])
  assert.notEqual(bad.status, 0, 'violating backlog owner, verdict prohibition, and verdict cap must fail')
  assert.equal(bad.json.ok, false)
  assertOwnerVerdictErrors(bad.json.errors ?? [])
  assert.equal(ok.status, 0, `valid fixture quarantine should pass: ${ok.out}`)
  assert.equal(ok.json.ok, true)
})

// ============================================================================
// 3. Real repo QUARANTINE.json verification
// ============================================================================

/** `EXCLUDE_SPECS=( "tier|file|reason" ... )` rows of run-fast-tests.sh, the same rows the script exports to node. */
function readExcludeSpecs() {
  const block = /^EXCLUDE_SPECS=\(\n([\s\S]*?)^\)$/m.exec(readFileSync(RUN_FAST_TESTS_SH, 'utf8'))
  assert.ok(block, 'EXCLUDE_SPECS array not found in scripts/run-fast-tests.sh')
  const excluded = parseTierSpecs([...block[1].matchAll(/^\s*"([^"]+)"\s*$/gm)].map(m => m[1]))
  assert.ok(excluded.size > 0, 'EXCLUDE_SPECS parsed to zero rows')
  return excluded
}

test('R3-06: checked-in tests/QUARANTINE.json retires provider-redaction debt and passes the quarantine check', () => {
  const qRaw = JSON.parse(readFileSync(join(REPO_ROOT, 'tests/QUARANTINE.json'), 'utf8')) as {
    version: number
    maxQuarantinedCases: number
    maxKernelVerdictQuarantinedCases: number
    entries: Array<{ file: string; ownerStream: string; expires: string; triageClass?: string }>
  }
  assert.equal(qRaw.version, 2)
  // Tooling auto-quarantine is repealed: zero quarantined cases, never a kernel verdict case.
  assert.equal(qRaw.maxQuarantinedCases, 0)
  assert.equal(qRaw.entries.length, 0)
  assert.equal(qRaw.maxKernelVerdictQuarantinedCases, 0)

  // Zero provider-redaction entries remain quarantined!
  const providerEntries = qRaw.entries.filter(e => isProviderRedactionTestFile(e.file))
  assert.deepEqual(providerEntries, [], 'provider-redaction suites must be completely out of quarantine')

  // The exact check `run-fast-tests.sh --check-only --quarantine tests/QUARANTINE.json` runs on the real repo:
  // git HEAD + main cap/expiry ratchet, no host-local backlog (owners fail closed), today's expiry, EXCLUDE_TESTS + stale entries.
  const check = checkQuarantineManifest({
    repoRoot: REPO_ROOT,
    quarantinePath: 'tests/QUARANTINE.json',
    testsDir: { kind: 'repo' },
    backlog: { kind: 'unsupplied' },
    baseline: { kind: 'git' },
    forbidKernelVerdicts: false,
    today: new Date().toISOString().slice(0, 10),
    excluded: readExcludeSpecs(),
    discovered: new Set(discoverTestFiles(join(REPO_ROOT, 'tests'))),
  })
  assert.deepEqual(check.errors, [], 'checked-in QUARANTINE.json failed the quarantine check')
  assert.equal(check.totalQuarantinedCases, qRaw.entries.length)
  assert.equal(check.maxQuarantinedCases, qRaw.maxQuarantinedCases)
})

// ============================================================================
// 4. AST-based test-shape ratchet (scripts/check-test-shape.ts)
// ============================================================================

test('R3-06: check-test-shape.ts flags readFileSync(src/**) + assert.match and enforces downward baseline ratchet', (t) => {
  const badSource = [
    "import assert from 'node:assert/strict'",
    "import { readFileSync } from 'node:fs'",
    "const src = readFileSync('src/server/example.ts', 'utf8')",
    'assert.match(src, /internalHelper/)',
    'assert.doesNotMatch(src, /legacyHelper/)',
  ].join('\n')
  const badReport = analyzeTestFileShape(badSource, 'tests/bad-shape.test.ts')
  assert.equal(badReport.srcTextReadLines.length, 1)
  assert.equal(badReport.sourceRegexAssertCount, 2)

  // Behavioral test without src/** readFileSync is NEVER flagged, even if it uses assert.match on runtime output.
  const goodSource = [
    "import assert from 'node:assert/strict'",
    "import { readFileSync } from 'node:fs'",
    "const fixture = readFileSync('tests/fixtures/sample.json', 'utf8')",
    'assert.match(fixture, /expected-output/)',
  ].join('\n')
  const goodReport = analyzeTestFileShape(goodSource, 'tests/good-behavioral.test.ts')
  assert.equal(goodReport.srcTextReadLines.length, 0)
  assert.equal(goodReport.sourceRegexAssertCount, 0)

  // Synthetic workspace ratchet test: unlisted new file and count growth both FAIL; reduction PASSES.
  const dir = makeTempDir(t, 'r306-shape-')
  const testsDir = join(dir, 'tests')
  mkdirSync(testsDir, { recursive: true })
  writeFileSync(join(testsDir, 'existing.test.ts'), badSource)
  writeFileSync(join(testsDir, 'behavioral.test.ts'), goodSource)

  const passScan = scanTestShape({
    rootDir: dir,
    baselineByFile: { 'tests/existing.test.ts': 2 },
  })
  assert.equal(passScan.ok, true)
  assert.equal(passScan.totalSourceRegexAsserts, 2)

  const reducedScan = scanTestShape({
    rootDir: dir,
    baselineByFile: { 'tests/existing.test.ts': 3 },
  })
  assert.equal(reducedScan.ok, true)
  assert.equal(reducedScan.reductions.length, 1)

  const grewScan = scanTestShape({
    rootDir: dir,
    baselineByFile: { 'tests/existing.test.ts': 1 },
  })
  assert.equal(grewScan.ok, false)
  assert.ok(grewScan.regressions.some(r => r.kind === 'count_increased'))

  const newFileScan = scanTestShape({
    rootDir: dir,
    baselineByFile: {},
  })
  assert.equal(newFileScan.ok, false)
  assert.ok(newFileScan.regressions.some(r => r.kind === 'new_file' && r.file === 'tests/existing.test.ts'))
  // The real-repo scan is the `node scripts/check-test-shape.ts` static guard in scripts/worker-gate.sh (same `ok`).
})
