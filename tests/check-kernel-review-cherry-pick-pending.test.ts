/**
 * `check-kernel-review.ts --fail-on-pending` on a release branch: `git cherry-pick -x <kernel-commit>` copies the kernel
 * change, but its `Post-review: pending <id>` stays on `main`. The release owes that review until it holds the closer.
 * Real git repos and worktrees, real CLI process.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'

const CHECK = resolve(import.meta.dirname, '..', 'scripts/check-kernel-review.ts')
const ID = 'r305-picked'
const CASE = 'r305-picked-case'
const PENDING = `Post-review: pending ${ID}`

/**
 * `main` lands branch `kernel` (kernel commit, then a test commit) after `release/v1` was cut. `marker` says where the
 * pending trailer sits: on the merge, on the empty commit the dispatcher adds on top of the branch, or on that commit
 * when the branch lands as a fast-forward. `beforeCut` adds commits to `main` that the release branch starts with.
 */
function fixture(
  t: TestContext,
  marker: 'merge' | 'branch-tip' | 'fast-forward',
  beforeCut: (git: (...args: string[]) => string) => void = () => {},
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-r305-picked-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repo, release] = [join(dir, 'repo'), join(dir, 'release')]
  mkdirSync(repo)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{ GIT_COMMITTER_EMAIL: 't@example.invalid', GIT_CONFIG_GLOBAL: '/dev/null' },
    ...{ GIT_CONFIG_NOSYSTEM: '1', HOME: dir, KOVO_STATE_DIR: join(dir, 'state') },
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
  }
  delete env.NODE_TEST_CONTEXT
  const gitIn = (cwd: string, ...args: string[]): string => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const git = (...args: string[]) => gitIn(repo, ...args)
  const commit = (file: string, message: string, body = `${file}\n`): string => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', message)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('README.md', 'init')
  beforeCut(git)
  git('worktree', 'add', '-q', '-b', 'release/v1', release)
  const unrelated = commit('docs.md', 'docs')
  git('checkout', '-q', '-b', 'kernel')
  const kernel = commit('src/server/kernel/a.ts', 'fix(kernel): a')
  const sibling = commit('tests/a.test.ts', 'test: a')
  if (marker !== 'merge') git('commit', '-q', '--allow-empty', '-m', `chore: async\n\n${PENDING}`)
  git('checkout', '-q', 'main')
  if (marker === 'fast-forward') git('merge', '-q', '--ff-only', 'kernel')
  else
    git(
      ...['merge', '-q', '--no-ff', '-m'],
      marker === 'merge' ? `Merge kernel\n\n${PENDING}` : 'Merge kernel',
      'kernel',
    )
  const pending = git('log', '-1', '--format=%H', `--grep=^${PENDING}`)
  const close = (rejecting = true) =>
    commit(
      `tests/parity/corpus/${CASE}.json`,
      `test(parity): close\n\nCloses-post-review: ${ID}\nReviewed-by: claude-opus-5-6 ${CASE}`,
      `${JSON.stringify({ id: CASE, side: 'fp', expected: { confirmed: !rejecting } })}\n`,
    )
  const check = () => {
    const argv = [CHECK, '--fail-on-pending', '--json', '--root', release]
    const r = spawnSync(process.execPath, argv, { encoding: 'utf8', env })
    const scan = JSON.parse(r.stdout) as {
      open: Array<{ reviewId: string; commit: string; closeFailures: string[] }>
      closed: Array<{ reviewId: string }>
    }
    return { code: r.status, open: scan.open, closed: scan.closed.map(e => e.reviewId) }
  }
  const pick = (...shas: string[]) => gitIn(release, 'cherry-pick', '-x', ...shas)
  return {
    ...{ repo, release, git, gitIn, unrelated, kernel, sibling, pending },
    close,
    check,
    pick,
  }
}

for (const marker of ['merge', 'branch-tip'] as const) {
  test(`a picked kernel commit owes the review registered on main (${marker} marker)`, t => {
    const f = fixture(t, marker)
    assert.equal(f.check().code, 0, 'no picks')
    f.pick(f.unrelated)
    assert.deepEqual([f.check().code, f.check().open], [0, []], 'only an unrelated pick')
    f.pick(f.kernel)
    const open = f.check()
    assert.equal(open.code, 1)
    assert.deepEqual(
      open.open.map(e => [e.reviewId, e.commit]),
      [[ID, f.pending]],
    )
    const closer = f.close()
    assert.equal(f.check().code, 1, 'a closer that is only on main closes nothing here')
    f.pick(closer)
    const done = f.check()
    assert.deepEqual([done.code, done.open, done.closed], [0, [], [ID]])
  })
}

test('a closer committed on the release branch itself closes the review', t => {
  const f = fixture(t, 'branch-tip')
  f.pick(f.kernel)
  const closer = f.close()
  f.gitIn(f.release, 'cherry-pick', closer)
  const done = f.check()
  assert.deepEqual([done.code, done.closed], [0, [ID]])
})

test('a picked closer without a rejecting case closes nothing', t => {
  const f = fixture(t, 'branch-tip')
  f.pick(f.kernel, f.close(false))
  const { code, open } = f.check()
  assert.equal(code, 1)
  assert.match(open[0]!.closeFailures.join(), /must be "side": "fp"/)
})

test('the marker is read from origin/main when there is no local main', t => {
  const f = fixture(t, 'branch-tip')
  f.pick(f.kernel)
  f.git('update-ref', 'refs/remotes/origin/main', 'main')
  f.git('checkout', '-q', '--detach')
  f.git('branch', '-q', '-D', 'main')
  assert.deepEqual([f.check().code, f.check().open.length], [1, 1])
})

test('a landing git cannot bound blocks a branch with picks and names the reason', t => {
  const f = fixture(t, 'fast-forward')
  assert.equal(f.check().code, 0, 'no picks')
  f.pick(f.unrelated)
  const { code, open } = f.check()
  assert.equal(code, 1)
  assert.match(open[0]!.closeFailures.join(), /cannot rule out a cherry-pick.*fast-forward landing/)
})

test('picks made on main before the cut are not traced', t => {
  const f = fixture(t, 'fast-forward', git => {
    for (const source of ['f'.repeat(40), git('rev-parse', 'HEAD')])
      git('commit', '-q', '--allow-empty', '-m', `old\n\n(cherry picked from commit ${source})`)
  })
  assert.deepEqual([f.check().code, f.check().open], [0, []])
  f.pick(f.kernel)
  assert.deepEqual([f.check().code, f.check().open.length], [1, 1], 'a pick after the cut is')
})
