/**
 * `check-kernel-review.ts --base <where the branch left main>` on a release branch: `git cherry-pick -x <kernel-commit>`
 * copies the kernel change, but its `Reviewed-by:` sits on another commit of the same landing. The release branch is
 * refused until it holds that review too. Real git repos and worktrees, real CLI process.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { kernelRepo, oracle, ORACLE, REPO_ROOT } from './helpers/kernel-review-first-repo.ts'

const CHECK = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const CASE = 'r305-picked-case'

/** `main` lands a kernel commit, a later commit and the review after `release/v1` was cut. */
function fixture(t: TestContext) {
  const f = kernelRepo(t)
  const fork = f.git('rev-parse', 'main')
  f.git('branch', 'release/v1')
  const commit = (file: string, text: string, message: string): string => {
    f.write(file, text)
    return f.commit(message)
  }
  f.git('checkout', '-q', 'main')
  const kernel = commit(ORACLE, oracle('  if (t.text) return false\n'), 'fix(kernel): a')
  const unrelated = commit('docs.md', 'docs\n', 'docs')
  const review = (rejecting = true) =>
    commit(
      `tests/parity/corpus/${CASE}.json`,
      `${JSON.stringify({ id: CASE, side: 'fp', expected: { confirmed: !rejecting } })}\n`,
      `review: a\n\nReviewed-by: claude-opus-5-6 ${CASE}\nAuthor-model: claude-opus-5-6`,
    )
  const pick = (...shas: string[]) => {
    f.git('checkout', '-q', 'release/v1')
    f.git('cherry-pick', '-x', ...shas)
  }
  const check = () => {
    const argv = [CHECK, '--base', fork, '--json', '--root', f.repo]
    const r = spawnSync(process.execPath, argv, { encoding: 'utf8', env: f.env })
    const { required, violations } = JSON.parse(r.stdout) as {
      required: boolean
      violations: string[]
    }
    return { code: r.status, required, why: violations.join('\n') }
  }
  return { ...f, kernel, unrelated, review, pick, check }
}

test('a picked kernel commit is refused until the review that covers it is picked too', t => {
  const f = fixture(t)
  const review = f.review()
  f.pick(f.unrelated)
  assert.deepEqual(f.check(), { code: 0, required: false, why: '' }, 'only an unrelated pick')
  f.pick(f.kernel)
  const open = f.check()
  assert.equal(open.code, 1)
  assert.match(open.why, /oracle\.ts\) requires an independent "Reviewed-by:/)
  f.commit('docs: a later clean commit hides nothing')
  assert.equal(f.check().code, 1)
  // `-x` appended its line to the paragraph with the `Reviewed-by:` trailer.
  f.pick(review)
  assert.match(f.git('log', '-1', '--format=%B'), /Author-model: .*\n\(cherry picked from commit /)
  assert.deepEqual(f.check(), { code: 0, required: true, why: '' })
})

test('a review committed on the release branch itself is accepted', t => {
  const f = fixture(t)
  f.pick(f.kernel)
  f.review()
  assert.deepEqual(f.check(), { code: 0, required: true, why: '' })
})

test('a picked review without a rejecting case is refused', t => {
  const f = fixture(t)
  const review = f.review(false)
  f.pick(f.kernel, review)
  const { code, why } = f.check()
  assert.equal(code, 1)
  assert.match(why, /must be a rejecting case/)
})
