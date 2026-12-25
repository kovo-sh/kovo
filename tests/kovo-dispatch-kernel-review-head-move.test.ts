/**
 * `reviewerHeadMoveProblem` over real `git` repos (`<5s`): a branch that merges trusted `main` during a kernel review
 * is judged only on its own commits. The merge commit and every commit `main` does not hold still need the active
 * reviewer's `Author-model` trailer, and an unresolvable `main` excludes nothing.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

// Untyped `.mjs` module: typed at the seam this test reads.
const { reviewerHeadMoveProblem } = (await import(
  new URL('../scripts/lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as {
  reviewerHeadMoveProblem(
    repoRoot: string,
    from: string,
    to: string,
    spawn: typeof spawnSync,
    model: string,
    trustedMainSha?: string | null,
  ): string | null
}

const MODEL = 'claude-opus-5-6'
const OTHER = 'claude-sonnet-5-5'

/** A repo on branch `feature` (cut from `main`); `from` is the head the review started at. */
function reviewRepo(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kr-head-move-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (...args: string[]): string => {
    const r = spawnSync('git', ['-C', dir, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const message = (subject: string, model: string | null) =>
    model === null ? ['-m', subject] : ['-m', subject, '-m', `Author-model: ${model}`]
  const commit = (subject: string, model: string | null): string => {
    git('commit', '-q', '--allow-empty', ...message(subject, model))
    return git('rev-parse', 'HEAD')
  }
  const merge = (ref: string, model: string | null): string => {
    git('merge', '-q', '--no-ff', ...message(`merge ${ref}`, model), ref)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'qa@example.invalid')
  git('config', 'user.name', 'qa')
  git('config', 'commit.gpgsign', 'false')
  commit('base', null)
  git('checkout', '-q', '-b', 'feature')
  const from = commit('author work', OTHER)
  /** Two commits land on `main` (no trailer, another model's trailer); back on `feature`. */
  const advanceMain = (): string[] => {
    git('checkout', '-q', 'main')
    const landed = [commit('landed plain', null), commit('landed other', OTHER)]
    git('checkout', '-q', 'feature')
    return landed
  }
  const problem = (to: string, ...main: [] | [string | null]) =>
    reviewerHeadMoveProblem(dir, from, to, spawnSync, MODEL, ...main)
  return { git, commit, merge, advanceMain, problem, from }
}

/** The problem names exactly `shas` as unattested. */
function assertCites(problem: string | null, shas: readonly string[]): void {
  assert.ok(problem, 'the head move must fail closed')
  const [reason, cited] = problem.split(': ')
  assert.equal(reason, "commit(s) without the reviewer's Author-model trailer")
  assert.deepEqual(cited?.split(',').sort(), shas.map(s => s.slice(0, 12)).sort())
}

describe('reviewerHeadMoveProblem when the branch merges trusted main', () => {
  it('passes a reviewer-attested merge of main', t => {
    const r = reviewRepo(t)
    r.advanceMain()
    r.commit('review evidence', MODEL)
    assert.equal(r.problem(r.merge('main', MODEL)), null)
  })

  for (const model of [null, OTHER])
    it(`rejects a merge of main attested by ${model ?? 'nobody'}`, t => {
      const r = reviewRepo(t)
      r.advanceMain()
      const merged = r.merge('main', model)
      assertCites(r.problem(merged), [merged])
    })

  it('rejects a foreign linear commit, also beside an attested merge of main', t => {
    const r = reviewRepo(t)
    const foreign = r.commit('foreign', null)
    assertCites(r.problem(foreign), [foreign])
    r.advanceMain()
    assertCites(r.problem(r.merge('main', MODEL)), [foreign])
  })

  it('rejects an attested merge of a non-main branch holding a foreign commit', t => {
    const r = reviewRepo(t)
    r.git('checkout', '-q', '-b', 'side', 'main')
    const foreign = r.commit('side work', null)
    r.git('checkout', '-q', 'feature')
    assertCites(r.problem(r.merge('side', MODEL)), [foreign])
  })

  it('checks the full range when main cannot be resolved', t => {
    const r = reviewRepo(t)
    const landed = r.advanceMain()
    const merged = r.merge('main', MODEL)
    assertCites(r.problem(merged, null), landed)
    r.git('branch', '-q', '-m', 'main', 'renamed')
    assertCites(r.problem(merged), landed)
  })

  it('rejects a rewound or rewritten head', t => {
    const r = reviewRepo(t)
    r.git('reset', '-q', '--hard', 'main')
    assert.match(r.problem(r.commit('rewritten', MODEL)) ?? '', /is not a descendant$/)
  })
})
