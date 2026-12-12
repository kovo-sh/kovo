/**
 * scripts/merge-batch.mjs: a premerge review note binds the exact base a branch is merged onto. Only a SOLO
 * landing of the reviewed branch on that base may skip the post-merge seam review; a branch that lands beside a
 * sibling (coalesced batch) or on top of one (solo fan-out roll) carries an unreviewed seam, so the landed range
 * is reviewed. Hermetic: real temp git repo, injected gate / kernel review / post-merge review.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const q = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'note-test',
  GIT_AUTHOR_EMAIL: 'note@test.local',
  GIT_COMMITTER_NAME: 'note-test',
  GIT_COMMITTER_EMAIL: 'note@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function setup(t: TestContext, names: readonly string[]) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-note-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-note-state-'))
  t.after(() => [repo, stateDir].forEach(d => rmSync(d, { recursive: true, force: true })))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  for (const name of names) {
    git('checkout', '-q', '-b', name, 'main')
    writeFileSync(join(repo, `${name}.txt`), `${name}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', name)
    // The preflight review bound to merge-base(main, head) = the batch's start base.
    const note = q.formatPremergeReviewNote({
      tree: git('rev-parse', `${name}^{tree}`),
      base,
      reviewer: 'claude-opus-5-5',
    })
    git('notes', `--ref=${q.PREMERGE_NOTES_REF}`, 'add', '-f', '-m', note, 'HEAD')
  }
  git('checkout', '-q', 'main')
  return { repo, stateDir }
}

type GateReq = { branches: string[] }
async function landedReview(t: TestContext, names: string[], gate: (r: GateReq) => boolean) {
  const env = setup(t, names)
  const reviews: { branches: { name: string }[] }[] = []
  const s = await mb.runMergeBatch(
    { repo: env.repo, base: 'main', remoteGate: 'off', stateDir: env.stateDir, branches: names },
    {
      gate: async (r: GateReq) => ({ ok: gate(r) }),
      kernelReview: () => ({ ok: true }),
      landingChecks: async () => ({ ok: true }),
      rerunOnBase: async () => ({ ok: true, failedCases: {}, error: '' }),
      pickSoloFanoutHosts: async () => ['w1', 'w2'],
      postMergeReview: (o: { branches: { name: string }[] }) => {
        reviews.push(o)
        return { started: true }
      },
      skipSync: true,
    },
  )
  assert.deepEqual([...s.merged].sort(), [...names].sort())
  return { s, reviews }
}

describe('merge-batch premerge notes bind the base each branch actually lands on', () => {
  test('clean twin: a lone noted branch landing on its reviewed base skips the seam review', async t => {
    const { s, reviews } = await landedReview(t, ['solo'], () => true)
    assert.equal(reviews.length, 0)
    assert.equal(s.postMergeReview?.skipped, 'premerge_notes')
  })

  test('two noted branches coalesced into one landing keep the post-merge seam review', async t => {
    const { s, reviews } = await landedReview(t, ['a', 'b'], () => true)
    assert.equal(s.gateCalls, 1, 'one coalesced gate + landing')
    assert.equal(reviews.length, 1, 'the a x b seam was never reviewed: the landed range is')
  })

  test('a red batch rolling noted solos onto a moved base keeps the post-merge seam review', async t => {
    // The pair fails, each solo passes: the first passer lands on M, the second re-gates and lands on M+first.
    const { reviews } = await landedReview(t, ['a', 'b'], r => r.branches.length === 1)
    assert.equal(reviews.length, 1, 'the second solo landed on a base its note does not bind')
  })
})
