// Rung-1: the pre-enqueue check (incremental tsc + graph-selected tests on the branch merged with current main)
// catches a broken implement branch BEFORE it enters the shared merge train. Real tsc (repo typescript) + the real
// gate runner against a throwaway git repo.
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  FAILING_TEST,
  PASSING_TEST,
  preEnqueueRepo,
  REPO_ROOT,
  type PreEnqueueRepo,
} from './helpers/pre-enqueue-fixture.ts'
// These cases pin the default impacted-suite runner path (KOVO_PRE_ENQUEUE_RUN_TESTS=0 is the static-only opt-out).
delete process.env.KOVO_PRE_ENQUEUE_RUN_TESTS

type Rec = Record<string, any>
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const tree = await load('scripts/lib/pre-enqueue-tree-check.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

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

/** A private fixture repo, so a case never shares scratch worktrees or branches with another. */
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

// In-process synchronous checks on the shared fixture repo (git checkouts): serial among themselves.
describe('runPreEnqueueCheck', { concurrency: 1 }, () => {
  for (const step of ['fast-test'] as const) {
    it(`${step} faults are inconclusive, while a real exit 1 fails`, t => {
      const own = ownRepo(t)
      const main = own.git('rev-parse', 'main')
      for (const [fault, code] of [
        ['setup', 'process.exit(75)'],
        ['timeout', 'setInterval(() => {}, 100)'],
        ['crash', "process.kill(process.pid, 'SIGKILL')"],
        ['spawn', null],
        ['fail', 'console.error("fixture failed"); process.exit(1)'],
      ] as const) {
        const verdict = tree.checkMergedTree(
          own.repo,
          { main, changedFiles: [] },
          (selected: number, deferredBuild: number, selection: string) => ({
            selected,
            deferredBuild,
            selection,
            elapsedMs: 0,
          }),
          {
            git: results.defaultGit,
            env: { ...process.env, KOVO_NO_TSC_CACHE: '1' },
            tests: ['tests/m.test.ts'],
            shard: 'tests',
            spawnSync: (_cmd: string, _args: string[], opts: Record<string, unknown>) =>
              code === null
                ? spawnSync(join(own.root, 'missing-checker'), [], { ...opts, encoding: 'utf8' })
                : spawnSync(process.execPath, ['-e', code], {
                    ...opts,
                    encoding: 'utf8',
                    // The `timeout` fault never exits, so it always runs into this cap: keep it short there.
                    timeout: fault === 'timeout' ? 100 : 1000,
                    killSignal: 'SIGKILL',
                  }),
          },
        )
        if (fault === 'fail') {
          assert.equal(verdict.kind, 'conclusive')
          assert.deepEqual([verdict.value.ok, verdict.value.reason], [false, step])
          assert.match(verdict.value.detail, /fixture failed/)
        } else {
          assert.equal(verdict.kind, 'inconclusive', JSON.stringify(verdict))
          assert.equal(verdict.fault, fault)
        }
      }
    })
  }

  it('passes a clean TS + new-test change (tsc ran, the impacted tests ran, cost reported)', () => {
    const fx = fixture('clean', {
      'src/b.ts': 'export const b: string = "b"\n',
      'tests/b.test.ts': `import '../src/b.ts'\n${PASSING_TEST}`,
    })
    const r = check(fx)
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.equal(r.skipped, undefined)
    assert.equal(r.tsc, 'ok')
    // tests/b.test.ts only: the preflight selector leaves the opaque tests/dyn.test.ts to the merge gate.
    assert.equal(r.selected, 1)
    assert.match(r.selection, /^scoped: preflight-affected: 1\/1 /)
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
})
