// Rung-1: the pre-enqueue check selects tests with the fail-closed reverse-import-graph selector (not just the
// branch's touched tests) and runs them on the branch MERGED WITH CURRENT MAIN, so an untouched test that imports
// a changed module (or a test main added after the fork) fails the enqueue instead of a 14-ticket merge batch.
// Real git + real tsc + the real gate runner + a real-process `merge-train-queue.mjs enqueue` on a temp repo.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { mTest, preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
// These cases pin the default impacted-suite runner path (KOVO_PRE_ENQUEUE_RUN_TESTS=0 is the static-only opt-out).
delete process.env.KOVO_PRE_ENQUEUE_RUN_TESTS

type Rec = Record<string, any>
const QUEUE_SCRIPT = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const fx = preEnqueueRepo()
const stateDir = mkdtempSync(join(tmpdir(), 'kovo-pre-enqueue-state-'))
after(() => {
  fx.dispose()
  rmSync(stateDir, { recursive: true, force: true })
})

/** Fork `agents/<name>` from main's current head, commit `files`, return to main. */
function branch(name: string, files: Record<string, string>): string {
  fx.git('checkout', '-q', '-b', `agents/${name}`, 'main')
  const sha = fx.commit(files)
  fx.git('checkout', '-q', 'main')
  return sha
}

// Every branch forks from the init commit; main then moves on with a test the branches never see.
const breakSha = branch('break', {
  'src/m.ts': 'export const m: number = 2\n',
  'tests/m.test.ts': mTest(2),
})
const okSha = branch('ok', {
  'src/n.ts': 'export const n = 1\n',
  'tests/n.test.ts': "import test from 'node:test'\nimport '../src/n.ts'\ntest('n', () => {})\n",
})
const conflictSha = branch('conflict', { 'src/x.ts': 'export const x = 2\n' })
fx.commit({ 'tests/later.test.ts': mTest(1), 'src/x.ts': 'export const x = 3\n' }, 'main moves')

function enqueue(name: string, ...extra: string[]) {
  const r = spawnSync(
    process.execPath,
    [QUEUE_SCRIPT, 'enqueue', '--branch', `agents/${name}`, '--repo', fx.repo, ...extra],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      // KOVO_POOL_OFF pins the pre-enqueue check local: a loaded host would place it on a real pool node.
      env: {
        ...process.env,
        KOVO_POOL_OFF: '1',
        KOVO_STATE_DIR: seedThisHostTrainRecord(stateDir),
      },
      // No per-spawn kill: the child is a real clean-tsc + fast-test (+ isolated retry) pipeline whose wall time
      // scales with host load; a fixed 20s SIGTERM fired under gate concurrency (status=null, truncated stderr).
      // Hangs stay bounded by the fast-test runner's per-file timeout, the one shared ceiling for every suite.
    },
  )
  const file = join(stateDir, 'merge-train-queue.json')
  const entries: Rec[] = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')).entries : []
  return {
    status: r.status,
    stderr: r.stderr,
    ticket: entries.find(e => e.branch === `agents/${name}`),
  }
}

describe('pre-enqueue impact selection', () => {
  it('selects untouched importers of a changed module and opaque dynamic importers, not unrelated tests', () => {
    const sel = pre.selectPreEnqueueTests(fx.repo, ['src/m.ts'])
    assert.match(sel.selection, /^scoped: /)
    assert.ok(sel.tests.includes('tests/m.test.ts'), 'importer of the changed module')
    assert.ok(sel.tests.includes('tests/later.test.ts'), 'importer main added after the fork')
    assert.ok(
      sel.tests.includes('tests/dyn.test.ts'),
      'opaque dynamic import fails closed (selected)',
    )
    assert.ok(!sel.tests.includes('tests/u0.test.ts'), 'unrelated test is not selected')
  })

  it('a merge conflict with current main fails before any worktree work, classified as a rebase bounce', () => {
    const r = pre.runPreEnqueueCheck({ repoRoot: fx.repo, branch: 'agents/conflict', skip: false })
    assert.deepEqual([r.ok, r.reason, r.selected], [false, 'conflict', 0])
    assert.match(r.detail, /merge conflict with main [0-9a-f]{12}: src\/x\.ts/)
    const text = pre.formatPreEnqueueFailure('conflict', r)
    assert.equal(results.classifyMergeFailure(text).reason, 'conflict')
  })
})

describe('merge-train-queue.mjs enqueue runs the pre-enqueue check (real process)', () => {
  it('a test the branch never touched fails on the merged tree: exit 1, failure printed, no ticket', () => {
    const r = enqueue('break')
    assert.equal(r.status, 1, r.stderr)
    assert.match(
      r.stderr,
      /PRE_ENQUEUE_FAIL branch=agents\/break sha=[0-9a-f]{12} reason=fast-test selected=\d+/,
    )
    assert.match(r.stderr, /FAILED_PHASES=fast behavioral suites/)
    assert.match(r.stderr, /tests\/later\.test\.ts/)
    assert.equal(r.ticket, undefined)
  })

  // selected=1: tests/n.test.ts; the preflight selector leaves the opaque tests/dyn.test.ts to the merge gate.
  it('a clean branch is checked (selected + elapsed reported) and ticketed at its head', () => {
    const r = enqueue('ok')
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /POST_JOB_PLACEMENT job=agents\/ok kind=pre-enqueue-check host=local/)
    assert.match(
      r.stderr,
      /PRE_ENQUEUE_CHECK branch=agents\/ok sha=[0-9a-f]{12} ok=1 selected=1 elapsed_ms=\d+ tsc=ok/,
    )
    assert.equal(r.ticket?.sha, okSha)
  })

  it('--skip-check writes the ticket without running the check and logs the skip', () => {
    const r = enqueue('conflict', '--skip-check') // never checked through the queue: no ledgered verdict
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stderr,
      /PRE_ENQUEUE_CHECK branch=agents\/conflict sha=[0-9a-f]{12} skipped=--skip-check/,
    )
    assert.doesNotMatch(r.stderr, /PRE_ENQUEUE_FAIL/)
    assert.equal(r.ticket?.sha, conflictSha)
  })

  it('a head whose pre-enqueue check failed is refused even with --skip-check: no ticket', () => {
    const r = enqueue('break', '--skip-check')
    assert.equal(r.status, 1, r.stderr)
    assert.match(
      r.stderr,
      /ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL branch=agents\/break sha=[0-9a-f]{12} reason=fast-test/,
    )
    assert.match(r.stderr, new RegExp(`sha=${breakSha.slice(0, 12)} `))
    assert.equal(r.ticket, undefined)
  })
})
