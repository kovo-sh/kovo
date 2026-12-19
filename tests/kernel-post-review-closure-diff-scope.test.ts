/**
 * Diff-scoped R3-05 range guard (`scripts/lib/kernel-post-review-scan.ts` `findReopenedPostReviewClosures`): only a
 * rejecting FP corpus case the range deletes, renames away, or flips can re-open an accepted post-review closure.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { findReopenedPostReviewClosures } from '../scripts/lib/kernel-post-review-scan.ts'
import { checkKernelReviewRepo } from '../scripts/check-kernel-review.ts'

const CHECK_KERNEL_REVIEW_TS = join(
  resolve(fileURLToPath(new URL('..', import.meta.url))),
  'scripts/check-kernel-review.ts',
)
const corpusJson = (id: string, confirmed = false, side = 'fp') =>
  `${JSON.stringify({ id, side, expected: { confirmed } }, null, 2)}\n`

/** base: pending `k-guard` closed by a commit citing `cited-fp`, plus an expedited obligation closed via `exp-fp`. */
function makeRepo(t: { after: (fn: () => void) => void }) {
  const repo = mkdtempSync(join(tmpdir(), 'kpr-diff-scope-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'commit.gpgsign=false', ...args], {
      cwd: repo,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'kpr@example.invalid')
  git('config', 'user.name', 'KPR Tester')
  mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })
  const corpus = (name: string) => join(repo, 'tests/parity/corpus', `${name}.json`)
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git(
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'fix(oracle): optimistic merge\n\nPost-review: pending k-guard',
  )
  git(
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'fix(oracle): hotfix\n\nExpedited-kernel-fix: operator:secops critical production bypass hotfix',
  )
  const expeditedId = `expedited-${git('rev-parse', 'HEAD').slice(0, 12)}`
  for (const id of ['cited-fp', 'exp-fp', 'uncited-fp', 'tp-case'])
    writeFileSync(corpus(id), corpusJson(id, id === 'tp-case', id === 'tp-case' ? 'tp' : 'fp'))
  git('add', '-A')
  git(
    'commit',
    '-q',
    '-m',
    `test(parity): close\n\nCloses-post-review: k-guard\nReviewed-by: claude-opus-5-5 cited-fp`,
  )
  git(
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    `test(parity): close expedited\n\nCloses-post-review: ${expeditedId}\nReviewed-by: claude-opus-5-5 exp-fp`,
  )
  const base = git('rev-parse', 'HEAD')
  const onBase = (msg: string, edit: () => void) => {
    git('switch', '-q', '--detach', base)
    edit()
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    const nameStatus = git('diff', '--no-renames', '--name-status', `${base}..HEAD`)
    const changes = { removedOrModified: [] as string[], added: [] as string[] }
    for (const line of nameStatus.split('\n').filter(Boolean)) {
      const [status, file] = line.split('\t') as [string, string]
      ;(status.startsWith('A') ? changes.added : changes.removedOrModified).push(file)
    }
    return findReopenedPostReviewClosures(repo, base, changes)
  }
  return { repo, base, corpus, onBase, expeditedId }
}

test('diff-scoped closure guard: flips and deletions of a cited case re-open; same-id renames and benign edits do not', t => {
  const { repo, base, corpus, onBase, expeditedId } = makeRepo(t)

  const flipped = onBase('test(parity): flip cited', () =>
    writeFileSync(corpus('cited-fp'), corpusJson('cited-fp', true)),
  )
  assert.deepEqual(
    flipped.map(r => [r.reviewId, r.removedCaseIds]),
    [['k-guard', ['cited-fp']]],
  )

  const renamedFile = onBase('test(parity): move cited file, same id', () => {
    rmSync(corpus('cited-fp'))
    writeFileSync(corpus('cited-fp-v2'), corpusJson('cited-fp'))
  })
  assert.deepEqual(renamedFile, [], 'the id survives in the added file')

  const benign = onBase('test(parity): reformat cited', () =>
    writeFileSync(
      corpus('cited-fp'),
      JSON.stringify({ expected: { confirmed: false }, side: 'fp', id: 'cited-fp' }),
    ),
  )
  assert.deepEqual(benign, [], 'still a rejecting FP case at HEAD')

  assert.deepEqual(
    onBase('test(parity): drop uncited and tp', () => {
      rmSync(corpus('uncited-fp'))
      rmSync(corpus('tp-case'))
    }),
    [],
  )

  const expedited = onBase('test(parity): drop expedited pin', () => rmSync(corpus('exp-fp')))
  assert.deepEqual(
    expedited.map(r => [r.reviewId, r.removedCaseIds]),
    [[expeditedId, ['exp-fp']]],
  )

  // Through the merge gate, as a real process: one violation naming the case, the review and the closer.
  const res = checkKernelReviewRepo({ rootDir: repo, baseRef: base })
  assert.equal(res.ok, false)
  assert.equal(res.violations.length, 1, res.violations.join('; '))
  assert.match(res.violations[0]!, new RegExp(`"exp-fp".*"${expeditedId}"`))
  const cli = spawnSync(
    process.execPath,
    [CHECK_KERNEL_REVIEW_TS, '--root', repo, '--base', base],
    { encoding: 'utf8' },
  )
  assert.equal(cli.status, 1, cli.stdout)
  assert.match(cli.stderr, /"exp-fp"/)
})

test('diff-scoped closure guard: an in-range re-closure keeps the review closed; an unreadable base fails closed', t => {
  const { repo, corpus, onBase } = makeRepo(t)
  const reclosed = onBase(
    'test(parity): re-pin\n\nCloses-post-review: k-guard\nReviewed-by: claude-opus-5-5 new-fp',
    () => {
      rmSync(corpus('cited-fp'))
      writeFileSync(corpus('new-fp'), corpusJson('new-fp'))
    },
  )
  assert.deepEqual(reclosed, [])
  assert.throws(
    () =>
      findReopenedPostReviewClosures(repo, 'HEAD', {
        removedOrModified: ['tests/parity/corpus/absent.json'],
        added: [],
      }),
    /not a readable blob/,
  )
})
