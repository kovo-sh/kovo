// @fixes R3-07
/**
 * Rung-1 (<5s) guard: `scripts/check-empty-catch.ts` watches the split `Execution` layers
 * (`src/server/orchestration/execution-*.ts`) in BOTH the empty-catch ratchet and the claim-owner
 * discipline check, failing closed on violations in a hermetic temp fixture and via the real CLI.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  BASELINE_EMPTY_CATCH_BY_FILE,
  runClaimDisciplineCheck,
  runEmptyCatchCheck,
} from '../scripts/check-empty-catch.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-empty-catch.ts')
const FIXTURE_REL = 'src/server/orchestration/execution-x.ts'

function withFixture(source: string, fn: (root: string) => void): void {
  const root = mkdtempSync(join(tmpdir(), 'kovo-empty-catch-split-'))
  try {
    mkdirSync(join(root, 'src', 'server', 'orchestration'), { recursive: true })
    writeFileSync(join(root, ...FIXTURE_REL.split('/')), source, 'utf8')
    fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const CLEAN_SOURCE = [
  'export function ok(report: (e: unknown) => void) {',
  '  try { return 1 } catch (err) { report(err) }',
  '  return 0',
  '}',
  '',
].join('\n')
const EMPTY_CATCH_SOURCE =
  'export function bad() { try { return 1 } catch { /* silent */ } return 0 }\n'
const CLAIM_VIOLATION_SOURCE = [
  'export function bad(store: { updateWorker(id: string, patch: object): void }) {',
  "  store.updateWorker('w', { status: 'running', leaseExpiresAt: Date.now() + 15 * 60_000 })",
  '}',
  '',
].join('\n')

describe('check-empty-catch watches split orchestration/execution-*.ts layers', () => {
  test('live repo: every orchestration/execution-*.ts is scanned and baselined at its exact count', () => {
    const live = runEmptyCatchCheck({ rootDir: REPO_ROOT })
    assert.equal(live.ok, true, `regressions: ${live.regressions.join('; ')}`)
    const split = readdirSync(join(REPO_ROOT, 'src', 'server', 'orchestration'))
      .filter(n => /^execution-[a-z0-9-]+\.ts$/.test(n))
      .map(n => `src/server/orchestration/${n}`)
    assert.ok(split.length > 0)
    for (const f of split) {
      assert.ok(
        Object.hasOwn(live.countsByFile, f),
        `${f} must be scanned by the empty-catch ratchet`,
      )
      assert.equal(
        live.countsByFile[f],
        BASELINE_EMPTY_CATCH_BY_FILE[f] ?? 0,
        `${f} baseline must equal its live count (no slack)`,
      )
    }
    const claim = runClaimDisciplineCheck(REPO_ROOT)
    assert.equal(claim.ok, true, JSON.stringify(claim.violations))
    assert.equal(claim.filesScanned, 2 + split.length)
  })

  test('runEmptyCatchCheck fails closed on a new empty catch in orchestration/execution-x.ts', () => {
    withFixture(CLEAN_SOURCE, root => {
      const clean = runEmptyCatchCheck({ rootDir: root, requireBaselinedFiles: false })
      assert.equal(clean.ok, true, clean.regressions.join('; '))
      assert.equal(clean.countsByFile[FIXTURE_REL], 0)
    })
    withFixture(EMPTY_CATCH_SOURCE, root => {
      const failed = runEmptyCatchCheck({ rootDir: root, requireBaselinedFiles: false })
      assert.equal(failed.ok, false)
      assert.equal(failed.countsByFile[FIXTURE_REL], 1)
      assert.equal(failed.regressions.length, 1)
      assert.match(
        failed.regressions[0]!,
        /execution-x\.ts: 1 empty catch\(es\) exceeds monotone baseline 0/,
      )
    })
  })

  test('runClaimDisciplineCheck fails closed on raw running writes / lease literals in orchestration/execution-x.ts', () => {
    withFixture(CLEAN_SOURCE, root => {
      const clean = runClaimDisciplineCheck(root)
      assert.equal(clean.ok, true)
      assert.equal(clean.filesScanned, 1, 'missing fixed owners are not counted as scanned')
    })
    withFixture(CLAIM_VIOLATION_SOURCE, root => {
      const failed = runClaimDisciplineCheck(root)
      assert.equal(failed.ok, false)
      assert.deepEqual(failed.violations.map(v => [v.file, v.kind]).sort(), [
        [FIXTURE_REL, 'hardcoded_lease_literal'],
        [FIXTURE_REL, 'raw_running_write'],
      ])
    })
  })

  test('real CLI process exits 1 for each violation class in execution-x.ts and 0 when clean', () => {
    const run = (root: string) =>
      spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8', timeout: 10_000 })
    withFixture(CLEAN_SOURCE, root => {
      const r = run(root)
      assert.equal(r.status, 0, r.stdout + r.stderr)
      assert.match(r.stdout, /check-claim-discipline PASS/)
    })
    withFixture(EMPTY_CATCH_SOURCE, root => {
      const r = run(root)
      assert.equal(r.status, 1, r.stdout + r.stderr)
      assert.match(r.stderr, /execution-x\.ts: 1 empty catch/)
    })
    withFixture(CLAIM_VIOLATION_SOURCE, root => {
      const r = run(root)
      assert.equal(r.status, 1, r.stdout + r.stderr)
      assert.match(r.stderr, /execution-x\.ts:2 raw_running_write/)
    })
  })
})
