/**
 * `skipPreflightReview` only skips the PRE-merge review: a dispatcher ticket dequeued from the merge train
 * clears the post-merge Opus review ONLY through a genuine tree+base-bound PASS premerge note.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pmr-test',
  GIT_AUTHOR_EMAIL: 'pmr@test.local',
  GIT_COMMITTER_NAME: 'pmr-test',
  GIT_COMMITTER_EMAIL: 'pmr@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pmr-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(
    join(repo, 'scripts', 'kernel-manifest.json'),
    '{"version":1,"files":["src/server/kernel/example.ts"]}\n',
  )
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'agents/dag')
  writeFileSync(join(repo, 'feature.txt'), 'non-kernel change\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'feature')
  git('checkout', '-q', 'main')
  const file = join(root, 'merge-train-queue.json')
  const branchSha = git('rev-parse', 'agents/dag')
  const baseSha = git('rev-parse', 'main')
  q.enqueueBranch({ branch: 'agents/dag', sha: branchSha, skipPreflightReview: true }, { file })
  const [claim] = q.dequeueReadyBatch({ file })
  const note = (verdict: string) =>
    git(
      'notes',
      `--ref=${q.PREMERGE_NOTES_REF}`,
      'add',
      '-f',
      '-m',
      q.formatPremergeReviewNote({
        verdict,
        tree: git('rev-parse', 'agents/dag^{tree}'),
        base: baseSha,
        reviewer: 'claude-opus-5-5',
      }),
      branchSha,
    )
  const verify = () =>
    q.verifyPremergeReview({ repo, branchSha, baseSha, opusReviewSha: claim.opusReviewSha })
  return { claim, note, verify }
}

test('a skipPreflightReview ticket without a premerge note keeps the post-merge review', t => {
  const f = fixture(t)
  assert.equal(f.claim.skipPreflightReview, true)
  const r = f.verify()
  assert.equal(r.ok, false)
  assert.match(r.reason, /no premerge review note/)
})

test('a genuine tree+base-bound PASS note clears the post-merge review', t => {
  const f = fixture(t)
  f.note('PASS')
  assert.equal(f.verify().ok, true)
})

test('a premerge note with a non-PASS verdict does not clear the post-merge review', t => {
  const f = fixture(t)
  f.note('FAIL')
  const r = f.verify()
  assert.equal(r.ok, false)
  assert.match(r.reason, /note verdict FAIL/)
})
