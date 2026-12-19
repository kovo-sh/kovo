/**
 * Proof (P1 candidate 1): a CI-derived main-red.lock must name EVERY failing test file the run reports, because
 * `redMainHold` -> `attributeLockedBounce('tests')` treats the lock's `failed_tests` as the complete set of
 * main-caused failures. A render cap (MAX_DIAG_ITEMS) applied by `failedTestsFromLog` drops files #13+ without a
 * `diagnostics_error`, so a bounce on a main-red file past the cap is misattributed as branch-local.
 * Hermetic: temp lock file, synthetic `gh run view --log-failed` text, stubbed probe, zero network (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (p: string) => (await import(pathToFileURL(join(REPO_ROOT, p)).href)) as Rec
const redLock = await load('scripts/lib/merge-train-red-lock.mts')
const redMain = await load('scripts/lib/kovo-dispatch-red-main.mts')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const FAILING = Array.from(
  { length: 20 },
  (_, i) => `tests/main-red-${String(i + 1).padStart(2, '0')}.test.ts`,
)
const PREFIX = 'fast-tests\tRun fast tests\t2026-12-17T10:00:00.0000000Z '
const CI_LOG = [
  ...FAILING.map(f => `${PREFIX}FAIL ${f}`),
  `${PREFIX}Fast-test summary (120s): 380/400 files passed, 20 failed (see above)`,
].join('\n')

describe('CI-derived main-red.lock names every failing test (attribution reads it as complete)', () => {
  it('failedTestsFromLog keeps all 20 run-reported failures or fails closed with a diagnostics error', () => {
    const r = redLock.failedTestsFromLog(CI_LOG)
    const complete = FAILING.every(f => r.failedTests.includes(f))
    assert.ok(
      complete || r.error !== '',
      `lock would name ${r.failedTests.length}/20 failing files with no diagnostics_error`,
    )
  })

  it('a bounce on main-red file #15 under the CI-written lock is deferred, not repaired as branch-local', () => {
    const fields = redLock.redLockFields({
      failedJobs: ['fast-tests > Run fast tests'],
      ...redLock.failedTestsFromLog(CI_LOG),
    })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-red-lock-uncapped-'))
    roots.push(dir)
    const lockFile = join(dir, 'main-red.lock')
    writeFileSync(lockFile, `source=ci_check\nsha=abc\n${fields}`)
    const said: string[] = []
    const hold = redMain.redMainHold(
      { preEnqueueReason: 'fast-test', preEnqueueFailedFiles: [FAILING[14]] },
      {
        stream: 's',
        lockFile,
        branchFiles: () => [],
        mainAlone: () => false,
        say: (l: string) => said.push(l),
      },
    )
    assert.equal(
      hold,
      'lock',
      `expected deferral on a main-red file; got ${String(hold)}: ${said.join(' | ')}`,
    )
    assert.ok(!said.some(l => l.includes('AUTO_REPAIR_RED_LOCK_BRANCH_LOCAL')), said.join('\n'))
  })
})
