/**
 * R3-05 overlap contract for the kovo-dispatch job-done hook, real child-process lane: drives the real `runJobDone`
 * against a hermetic temp git repo, including the production child-process pre-enqueue check with a typecheck child
 * and the real fast-test runner beside a blocking reviewer child. Scripted-check cases:
 * `tests/kovo-dispatch-kernel-review-overlap-scripted-checks.test.ts`; review chain attestation:
 * `tests/kovo-dispatch-kernel-review-overlap-review-chain.test.ts`; shared harness:
 * `tests/helpers/slow-split-kernel-review-overlap.ts`.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { EMPTY_QUARANTINE_JSON } from './helpers/pre-enqueue-fixture.ts'
import {
  BRANCH,
  caseEnv,
  jobDone,
  ov,
  PASS,
  type Pre,
  REPO_ROOT,
  rs,
  setup,
  stats,
  tmp,
} from './helpers/slow-split-kernel-review-overlap.ts'

describe('kovo-dispatch R3-05: kernel review overlaps the pre-enqueue check', () => {
  /** Repo with a fake `tscMs` tsc (touches `marker` when set), a warm buildinfo and `tests/fixture.test.ts`. */
  function realFixture(t: TestContext, testBody: string, marker?: string, tscMs = 200) {
    const s = setup(t, {
      '.gitignore': 'node_modules\n.kovo/\n',
      'tsconfig.json': '{}\n',
      'src/a.ts': 'export const a = 1\n',
      'tests/fixture.test.ts': `import { test } from 'node:test'\n${testBody}\n`,
      'tests/QUARANTINE.json': EMPTY_QUARANTINE_JSON,
    })
    symlinkSync(join(REPO_ROOT, 'scripts'), join(s.repo, 'scripts'))
    s.git('add', 'scripts')
    s.git('commit', '-q', '--amend', '--no-edit')
    mkdirSync(join(s.repo, 'node_modules/typescript/bin'), { recursive: true })
    const touch = marker ? `require('node:fs').writeFileSync(${JSON.stringify(marker)}, '')\n` : ''
    writeFileSync(
      join(s.repo, 'node_modules/typescript/bin/tsc'),
      `${touch}setTimeout(() => {}, ${tscMs})\n`,
    )
    mkdirSync(join(s.repo, '.kovo'))
    writeFileSync(join(s.repo, '.kovo/tsc.tsbuildinfo'), '{}\n')
    return s
  }
  const block = (ms: number) =>
    assert.equal(spawnSync(process.execPath, ['-e', `setTimeout(() => {}, ${ms})`]).status, 0)
  /**
   * Block the main thread until `marker` exists, in ONE child that polls it (exit 0), never one node boot per poll:
   * under gate load a spawn-per-50ms loop boots dozens of processes that compete with the very check child it waits
   * on, and keeps spawning long after a timed-out case. The child gives up (exit 1) only past the 25s case budget's
   * reach, so the case budget stays the one clock.
   */
  const blockUntil = (marker: string) => {
    const poll = `const fs = require('node:fs'); const end = Date.now() + 20000
const t = setInterval(() => { if (fs.existsSync(process.argv[1])) process.exit(0); if (Date.now() > end) process.exit(1) }, 10)`
    const r = spawnSync(process.execPath, ['-e', poll, marker])
    assert.equal(r.status, 0, 'pre-enqueue tsc never started')
  }
  /** Async twin of the marker wait: in the concurrent lane a review must not freeze its siblings' event loop. */
  const awaitMarker = async (marker: string) => {
    for (let i = 0; i < 200 && !existsSync(marker); i++) await delay(50)
    assert.ok(existsSync(marker), 'pre-enqueue tsc never started')
  }

  test('the child-process scratch merge checks current main during a blocking review', async t => {
    const marker = join(tmp(t, 'kovo-ov-marker-'), 'tsc-started')
    const s = realFixture(
      t,
      [
        "import assert from 'node:assert/strict'",
        "import { readFileSync } from 'node:fs'",
        "test('sees main', () => assert.equal(readFileSync(new URL('../main-only.txt', import.meta.url), 'utf8'), 'new'))",
      ].join('\n'),
      marker,
      700, // a check long enough to measurably overlap the 1200ms blocking review (saved_ms >= 500)
    )
    const main = join(tmp(t, 'kovo-ov-main-'), 'wt')
    s.git('worktree', 'add', '-q', main, 'main')
    writeFileSync(join(main, 'main-only.txt'), 'new')
    s.git('-C', main, 'add', 'main-only.txt')
    s.git('-C', main, 'commit', '-q', '-m', 'advance main')
    s.git('worktree', 'remove', main)
    const h = await jobDone(t, s, {
      real: true,
      // A synchronous reviewer child blocks the main thread exactly like the production chain. It blocks only
      // once the child check has started (its tsc touched `marker`): the child's boot time under load is not
      // part of the overlap contract, so the overlap is synchronized, not raced against a fixed review length.
      review: () => {
        blockUntil(marker)
        block(1200)
        return { ok: true }
      },
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.merges, 1)
    assert.match(h.log, /PRE_ENQUEUE_CHECK job=feat ok=1 selected=1 elapsed_ms=\d+ tsc=ok/)
    const m = h.log.match(
      /KERNEL_REVIEW_OVERLAP job=feat review_ms=(\d+) pre_enqueue_ms=(\d+) saved_ms=(\d+)/,
    )
    assert.ok(m, h.log)
    t.diagnostic(m[0])
    assert.ok(
      Number(m[3]) >= 500,
      `saved_ms=${m[3]}: the child check ran during the blocking review`,
    )
  })

  // Synchronous (the in-process check blocks on its git / tsc / test children), so it runs here in the serial lane:
  // inside the concurrent describe it would freeze every sibling's event loop for its whole check.
  test('the shared pre-enqueue check tests the pinned SHA after the branch advances', t => {
    const s = realFixture(t, "test('pinned', () => { throw new Error('pinned-head-bug') })")
    const before = s.git('rev-parse', 'HEAD')
    let after: string | undefined
    const run = ov.preEnqueueWithHeads(
      { stream: 'feat', branch: BRANCH, localWorktree: s.repo, postJobPool: 'local' },
      {
        repoRoot: s.repo,
        env: caseEnv(t),
        say: () => {},
        git: (cwd: string, args: string[], timeout?: number) => {
          const result = rs.defaultGit(cwd, args, timeout)
          if (!after && args.at(-1) === `refs/heads/${BRANCH}^{commit}`) {
            writeFileSync(
              join(s.repo, 'tests/fixture.test.ts'),
              "import { test } from 'node:test'\ntest('fixed', () => {})\n",
            )
            s.git('add', 'tests/fixture.test.ts')
            after = s.commit('fix fixture after pin')
          }
          return result
        },
      },
    )
    assert.notEqual(after, before)
    assert.equal(run.headStart, before)
    assert.equal(run.headEnd, after)
    assert.equal(run.pre.ok, false)
    if (!run.pre.ok) assert.match(run.pre.detail, /pinned-head-bug/)
  })

  // Each case owns its temp repo + host sandbox (caseEnv); the checks run in child processes, so they overlap. The
  // reviews here wait asynchronously (an awaited runKernelReview), so one case's review never freezes the event loop
  // its siblings need to observe their own children's exits. The blocking (synchronous) reviewer contract stays pinned
  // by the serial saved_ms timing case above. At most 3 cases overlap: each real check is a chain of ~6 node children
  // (check child, tsc, runner, pin re-exec, test child), so an unbounded burst multiplies every case's wall time by the
  // lane width on a loaded gate host, while 3 keeps the file's total near the unbounded one.
  describe('real pre-enqueue checks (independent repos)', { concurrency: 3 }, () => {
    test('remote job: a worktree the review chain attaches mid-review still gets the warm tsc check', async t => {
      const marker = join(tmp(t, 'kovo-ov-marker-'), 'tsc-started')
      const s = realFixture(t, "test('ok', () => {})", marker)
      rmSync(join(s.repo, '.kovo'), { recursive: true })
      const wt = join(tmp(t, 'kovo-ov-remote-wt-'), 'wt')
      const h = await jobDone(t, s, {
        real: true,
        remote: { localWorktree: wt },
        // Like ensureWorktree: the remote job's worktree (+ warm buildinfo) appears only during the review.
        review: async () => {
          await delay(1200)
          s.git('checkout', '-q', '--detach')
          s.git('worktree', 'add', '-q', wt, BRANCH)
          mkdirSync(join(wt, '.kovo'))
          writeFileSync(join(wt, '.kovo/tsc.tsbuildinfo'), '{}\n')
          return { ok: true }
        },
      })
      assert.equal(h.result.exit, 0, h.log)
      assert.equal(h.merges, 1)
      assert.ok(existsSync(marker), `tsc never ran on the remote job: ${h.log}`)
      assert.match(
        h.log,
        /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=pre-enqueue warm_buildinfo=available/,
      )
      assert.match(h.log, /PRE_ENQUEUE_CHECK job=feat ok=1 selected=1 elapsed_ms=\d+ tsc=ok/)
    })

    // The review can skip before attaching a remote job's worktree. The check still runs on its committed tip.
    for (const [name, body, enqueued] of [
      [
        'a failing touched test blocks the enqueue',
        "test('bug', () => { throw new Error('remote-bug') })",
        false,
      ],
      ['a passing touched test enqueues once', "test('ok', () => {})", true],
    ] as const) {
      test(`remote job, kernel review SKIP, never-attached worktree: ${name}`, async t => {
        const s = realFixture(t, body)
        const wt = join(tmp(t, 'kovo-ov-remote-wt-'), 'never-attached')
        const h = await jobDone(t, s, {
          real: true,
          remote: { localWorktree: wt },
          review: () => ({ ok: true, skipped: true }),
        })
        assert.equal(existsSync(wt), false)
        assert.doesNotMatch(h.log, /tsc-cold-cache/)
        assert.equal(h.merges, enqueued ? 1 : 0, h.log)
        if (enqueued) {
          assert.equal(h.result.exit, 0, h.log)
          assert.match(h.log, /PRE_ENQUEUE_CHECK job=feat ok=1 selected=1 elapsed_ms=\d+ tsc=ok/)
        } else {
          assert.equal(h.result.exit, 1)
          assert.equal(h.result.detail, 'merge-failed')
          assert.match(h.log, /PRE_ENQUEUE_FAIL job=feat reason=fast-test/)
          assert.match(h.result.merge.summary, /remote-bug/)
        }
      })
    }

    test('a cold typecheck still runs impacted tests in the scratch merge', async t => {
      const s = realFixture(t, "test('bug', () => { throw new Error('cold-bug') })")
      rmSync(join(s.repo, '.kovo'), { recursive: true })
      const h = await jobDone(t, s, { real: true, review: () => ({ ok: true }) })
      assert.match(h.log, /PRE_ENQUEUE_FAIL job=feat reason=fast-test selected=1/)
      assert.match(h.result.merge.summary, /cold-bug/)
      assert.equal(h.merges, 0, h.log)
      assert.equal(h.result.detail, 'merge-failed')
    })

    test('a bound pre-enqueue result without a touched-test verdict fails closed, never enqueues', async t => {
      const s = setup(t)
      const skipped: Pre = { ...PASS, skipped: 'no-branch' }
      const h = await jobDone(t, s, { review: () => ({ ok: true }), pre: () => skipped })
      assert.equal(h.merges, 0)
      assert.equal(h.result.exit, 1)
      assert.match(h.log, /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=pre-enqueue skipped=no-branch/)
      assert.match(h.log, /KERNEL_REVIEW_OVERLAP_NO_VERDICT job=feat skipped=no-branch/)
    })

    test('a passing review + an infra-inconclusive check on its head -> deferred to the train, attestation kept', async t => {
      const s = setup(t)
      const head0 = s.git('rev-parse', 'HEAD')
      const fault = 'setup worktree-add exit=128 stderr="fatal: missing but locked worktree"'
      const deferred: Pre = {
        ...stats,
        ok: true,
        tsc: 'skipped',
        skipped: `infra-inconclusive:${fault}`,
      }
      const h = await jobDone(t, s, {
        review: () => ({ ok: true, head: head0 }),
        pre: () => deferred,
      })
      assert.equal(h.result.exit, 0, h.log)
      assert.equal(h.result.detail ?? null, null)
      assert.equal(h.result.attestedHead, head0, 'the R3-05 review attestation is kept')
      assert.equal(h.result.mergePending, true, 'the merge train (and its full gate) decides')
      assert.equal(h.merges, 1)
      assert.match(
        h.log,
        /KERNEL_REVIEW_OVERLAP_DEFERRED_TO_TRAIN job=feat fault=setup worktree-add/,
      )
      assert.doesNotMatch(h.log, /_NO_VERDICT|_RERUN|premerge-head-unattested/)
    })

    test('a failed review + an infra-inconclusive check -> the review detail, never a train deferral', async t => {
      const deferred: Pre = {
        ...stats,
        ok: true,
        tsc: 'skipped',
        skipped: 'infra-inconclusive:crash x',
      }
      const h = await jobDone(t, setup(t), {
        review: () => ({ ok: false, detail: 'kernel-review-failed' }),
        pre: () => deferred,
      })
      assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'kernel-review-failed', 0])
      assert.doesNotMatch(h.log, /DEFERRED_TO_TRAIN/)
    })

    test('reviewer worktree edits never reach the concurrent check: it checks the committed head bytes', async t => {
      const marker = join(tmp(t, 'kovo-ov-marker-'), 'tsc-started')
      const failing = "test('committed', () => { throw new Error('committed-head-bug') })"
      const s = realFixture(t, failing, marker)
      const fixture = join(s.repo, 'tests/fixture.test.ts')
      const h = await jobDone(t, s, {
        real: true,
        // Once tsc starts in the scratch tree, the reviewer edits the branch worktree to mask the committed failure.
        review: async () => {
          await awaitMarker(marker)
          writeFileSync(fixture, "import { test } from 'node:test'\ntest('masked', () => {})\n")
          await delay(1200)
          writeFileSync(fixture, `import { test } from 'node:test'\n${failing}\n`)
          return { ok: true }
        },
      })
      assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'merge-failed', 0], h.log)
      assert.match(h.log, /PRE_ENQUEUE_FAIL job=feat reason=fast-test/)
      const worktrees = s.git('worktree', 'list', '--porcelain').split('\n')
      assert.equal(worktrees.filter(l => l.startsWith('worktree ')).length, 1, 'snapshot removed')
    })
  })
})
