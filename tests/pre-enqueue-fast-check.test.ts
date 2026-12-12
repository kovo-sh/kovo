// Rung-1: the pre-enqueue check (incremental tsc + graph-selected tests on the branch merged with current main)
// catches a broken implement branch BEFORE it enters the shared merge train, and routes the failure to
// --auto-repair. Real tsc (repo typescript) + the real gate runner + a real-process
// `node scripts/kovo-dispatch.mjs job-done` against a throwaway git repo.
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  FAILING_TEST,
  PASSING_TEST,
  preEnqueueRepo,
  REPO_ROOT,
  type PreEnqueueRepo,
} from './helpers/pre-enqueue-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

type Rec = Record<string, any>
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')

const repo = preEnqueueRepo()
after(() => repo.dispose())

/**
 * Gate-runner knobs for the fixture's tiny selections: no contention-flake re-run of a deliberately failing file
 * and no host timing-history I/O (a failure stays a hard FAIL with the same detail).
 */
const RUNNER_ENV = { KOVO_NO_FLAKE_RETRY: '1', KOVO_FAST_TEST_TIMINGS: '0' }

/** `agents/<stream>` forked from main with `files` committed (main stays checked out). */
function fixture(stream: string, files: Record<string, string>, on: PreEnqueueRepo = repo) {
  const branch = `agents/${stream}`
  on.git('checkout', '-q', '-b', branch, 'main')
  on.commit(files)
  on.git('checkout', '-q', 'main')
  return { root: on.root, repo: on.repo, branch }
}

/** A private fixture repo, so concurrent job-done hooks never share scratch worktrees or branches. */
function ownRepo(t: TestContext) {
  const r = preEnqueueRepo()
  t.after(() => r.dispose())
  return r
}

const check = (fx: ReturnType<typeof fixture>, deps: Rec = {}) =>
  pre.runPreEnqueueCheck(
    { repoRoot: fx.repo, branch: fx.branch, skip: false },
    { env: { ...process.env, ...RUNNER_ENV }, ...deps },
  )

/** Real-process job-done hook on `fx` with auto-merge on; returns the JobDoneResultV1 file + stderr. */
async function runHook(
  t: TestContext,
  fx: ReturnType<typeof fixture>,
  stream: string,
  job: Rec = {},
  extraEnv: Rec = {},
) {
  const resultsDir = join(fx.root, 'results', stream)
  mkdirSync(resultsDir, { recursive: true })
  const log = join(resultsDir, 'job.log')
  writeFileSync(log, '')
  const ctxFile = join(resultsDir, 'ctx.json')
  const full = {
    stream,
    mode: 'implement',
    branch: fx.branch,
    localWorktree: fx.repo,
    out: null,
    autoMerge: true,
    deferMerge: true,
    ...job,
  }
  writeFileSync(
    ctxFile,
    JSON.stringify({ repoRoot: fx.repo, resultsDir, jobs: { [stream]: full } }),
  )
  const env = {
    ...process.env,
    JOB_NAME: stream,
    JOB_EXIT: '0',
    JOB_LOG: log,
    JOB_NODE: 'local',
    // The check is pool-placed (post-job-placement): pin it here so a dev host never ships fixtures to a node.
    KOVO_POOL_OFF: '1',
    ...RUNNER_ENV,
    ...extraEnv,
  }
  const r = await spawnAsync(t, process.execPath, [SCRIPT, 'job-done', '--ctx', ctxFile], {
    cwd: REPO_ROOT,
    env,
    timeout: 30000,
  })
  assert.equal(r.status, 0, `job-done hook crashed: ${r.stderr}`)
  return {
    res: JSON.parse(readFileSync(join(resultsDir, `${stream}.json`), 'utf8')),
    stderr: r.stderr,
  }
}

// Two serial lanes overlap: the job-done hooks run in child processes, so they progress while the in-process
// (synchronous) checks below run. Each lane is serial because every hook / check runs a full pre-enqueue pipeline
// (trailer guards + tsc + the real gate runner); fanning all of them out at once times out on a loaded gate node.
describe('pre-enqueue fast check', { concurrency: true }, () => {
  // Each case owns its fixture repo, so this lane never shares git checkouts or scratch worktrees with the other.
  describe(
    'kovo-dispatch job-done: pre-enqueue check gates the merge train',
    { concurrency: 1 },
    () => {
      it('a pulled-back (remote) branch gets the same merged-tree check and leaves no scratch worktree', async t => {
        const own = ownRepo(t)
        const scratch = mkdtempSync(join(own.root, 'scratch-'))
        const fx = fixture(
          'remote-broken',
          {
            'tests/pulled back.test.ts':
              "import test from 'node:test'\ntest('pulled-back', () => { throw new Error('remote touched test failed') })\n",
          },
          own,
        )
        const gone = { localWorktree: join(own.root, 'gone') }
        const { res, stderr } = await runHook(t, fx, 'remote-broken', gone, {
          JOB_NODE: 'kovo-worker-1',
          KOVO_TMPDIR: scratch,
        })
        assert.match(
          stderr,
          /PRE_ENQUEUE_FAIL job=remote-broken reason=fast-test selected=\d+ elapsed_ms=\d+ failed=tests\/pulled back\.test\.ts first_error="/,
        )
        assert.doesNotMatch(stderr, /MERGE_DEFERRED|MERGE_START/)
        assert.deepEqual([res.exit, res.detail, res.mergePending], [1, 'merge-failed', undefined])
        assert.match(res.merge.summary, /remote touched test failed/)
        assert.match(res.merge.summary.split('\n')[0], /PRE_ENQUEUE_FAIL .* failed=tests\/pulled/)
        assert.equal(res.merge.preEnqueueReason, 'fast-test')
        assert.deepEqual(
          readdirSync(scratch).filter(d => d.startsWith('kovo-pre-enqueue-')),
          [],
        )
        assert.equal(own.git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
      })

      it('a tsc failure never enqueues: merge-failed row classified tsc, no MERGE_DEFERRED / MERGE_START', async t => {
        const fx = fixture('bad', { 'src/b.ts': 'export const b: number = "nope"\n' }, ownRepo(t))
        const { res, stderr } = await runHook(t, fx, 'bad')
        assert.match(
          stderr,
          /PRE_ENQUEUE_FAIL job=bad reason=tsc selected=0 elapsed_ms=\d+ failed=src\/b\.ts first_error="src\/b\.ts\(1,14\)/,
        )
        assert.doesNotMatch(stderr, /MERGE_DEFERRED|MERGE_START/)
        assert.equal(res.exit, 1)
        assert.equal(res.detail, results.MERGE_FAILED)
        assert.notEqual(res.mergePending, true)
        assert.match(res.merge.summary, /error TS2322/)
        assert.deepEqual(results.classifyMergeFailure(res.merge.summary), {
          repairable: true,
          reason: 'tsc',
        })
      })

      it('a green branch logs PRE_ENQUEUE_CHECK ok=1 and is enqueued (clean twin); the flag skips the check', async t => {
        const own = ownRepo(t)
        const fx = fixture(
          'good',
          { 'src/b.ts': 'export const b: number = 2\n', 'tests/b.test.ts': PASSING_TEST },
          own,
        )
        const { res, stderr } = await runHook(t, fx, 'good')
        assert.match(
          stderr,
          /\[kovo-dispatch\] PRE_ENQUEUE_CHECK job=good ok=1 selected=2 elapsed_ms=\d+ tsc=ok/,
        )
        assert.match(stderr, /MERGE_DEFERRED job=good/)
        assert.deepEqual([res.exit, res.mergePending], [0, true])
        const bad = fixture('off', { 'src/b.ts': 'export const b: number = "nope"\n' }, own)
        const off = await runHook(t, bad, 'off', { noPreEnqueueCheck: true })
        assert.match(
          off.stderr,
          /PRE_ENQUEUE_CHECK job=off ok=1 selected=0 elapsed_ms=\d+ skipped=disabled/,
        )
        assert.equal(off.res.mergePending, true)
      })

      it('the failed row feeds AUTO_REPAIR with the exact tsc tail and is re-merged only after repair', async t => {
        const fx = fixture('fix', { 'src/b.ts': 'export const b: number = "nope"\n' }, ownRepo(t))
        const { res } = await runHook(t, fx, 'fix')
        const row = {
          stream: 'fix',
          branch: fx.branch,
          mode: 'implement',
          exit: res.exit,
          detail: res.detail,
          merge: res.merge,
        }
        const said: string[] = []
        const prompts: string[] = []
        const out = await dag.runAutoRepair(row, {
          attempts: 1,
          say: (l: string) => said.push(l),
          rebase: async () => ({ ok: true, note: 'rebased' }),
          remerge: async () => assert.fail('a tsc bounce is never a rebase-only re-merge'),
          reformat: async () => assert.fail('a tsc bounce is never the oxfmt path'),
          redispatch: async (_r: Rec, prompt: string) => {
            prompts.push(prompt)
            return { exit: 0, detail: null, merge: { exit: 0, line: 'merged' } }
          },
        })
        assert.ok(
          said.some(l => /AUTO_REPAIR job=fix attempt=1\/1 reason=tsc/.test(l)),
          said.join('\n'),
        )
        assert.equal(prompts.length, 1)
        assert.match(prompts[0], /src\/b\.ts\(1,14\): error TS2322/)
        assert.deepEqual([out.exit, out.repaired], [0, 1])
      })
    },
  )

  // In-process synchronous checks on the shared fixture repo (git checkouts): serial among themselves.
  describe('runPreEnqueueCheck', { concurrency: 1 }, () => {
    it('passes a clean TS + new-test change (tsc ran, the impacted tests ran, cost reported)', () => {
      const fx = fixture('clean', {
        'src/b.ts': 'export const b: string = "b"\n',
        'tests/b.test.ts': `import '../src/b.ts'\n${PASSING_TEST}`,
      })
      const r = check(fx)
      assert.equal(r.ok, true, JSON.stringify(r))
      assert.equal(r.skipped, undefined)
      assert.equal(r.tsc, 'ok')
      assert.equal(r.selected, 2) // tests/b.test.ts + the opaque tests/dyn.test.ts
      assert.match(r.selection, /^scoped: graph-scoped/)
      assert.equal(typeof r.elapsedMs, 'number')
    })

    it('fails fast with reason tsc on a type error (exact compiler line in detail)', () => {
      const fx = fixture('tsc', {
        'src/b.ts': 'export const b: number = "nope"\n',
        'tests/b.test.ts': FAILING_TEST,
      })
      const r = check(fx)
      assert.equal(r.ok, false)
      assert.equal(r.reason, 'tsc')
      assert.match(r.detail, /src\/b\.ts\(1,14\): error TS2322/)
    })

    it('fails with reason fast-test on a failing selected test', () => {
      const fx = fixture('test', {
        'src/b.ts': 'export const b = 1\n',
        'tests/b.test.ts': FAILING_TEST,
      })
      const r = check(fx)
      assert.equal(r.ok, false)
      assert.equal(r.reason, 'fast-test')
      assert.match(r.detail, /pre-enqueue boom/)
      assert.ok(r.selected >= 1)
    })

    it('skips without a child process when disabled or when the branch adds nothing over main', () => {
      const spawnSync = () => assert.fail('no tsc / test run for a skipped check')
      const fx = fixture('docs', { 'docs/x.md': '# x\n' })
      const off = pre.runPreEnqueueCheck(
        { repoRoot: fx.repo, branch: fx.branch, skip: true },
        { spawnSync },
      )
      assert.deepEqual([off.ok, off.skipped, off.selected], [true, 'disabled', 0])
      const same = pre.runPreEnqueueCheck(
        { repoRoot: fx.repo, branch: 'main', skip: false },
        { spawnSync },
      )
      assert.deepEqual([same.ok, same.skipped], [true, 'no-changes'])
    })
  })
})
