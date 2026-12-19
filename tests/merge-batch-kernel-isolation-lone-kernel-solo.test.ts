/**
 * scripts/lib/merge-batch-kernel-isolation.mts `landingReviewDecision`: a failed group landing review is NOT the
 * lone kernel-lane member's own verdict when the batch has other members — a sibling's trailers (e.g.
 * `Reviewed-by:`) change the R3-05 policy for the whole range. That member re-gates solo (its own full review);
 * only a truly single-member landing is blocked on the spot.
 *
 * Hermetic: real temp git repo + the real partition (git show / git diff).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { landingReviewDecision } from '../scripts/lib/merge-batch-kernel-isolation.mts'

const MANIFEST = 'scripts/kernel-manifest.json'
const LISTED = 'src/server/verify/listed-oracle.ts'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'lone-kernel-test',
  GIT_AUTHOR_EMAIL: 'lone@test.local',
  GIT_COMMITTER_NAME: 'lone-kernel-test',
  GIT_COMMITTER_EMAIL: 'lone@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function setup(t: TestContext, branches: Record<string, { file: string; trailer?: string }>) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-lone-kernel-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  git('init', '-q', '-b', 'main')
  put(MANIFEST, `${JSON.stringify({ version: 1, files: [LISTED] })}\n`)
  put(LISTED, 'export const listed = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  for (const [b, { file, trailer }] of Object.entries(branches)) {
    git('checkout', '-q', '-b', b, 'main')
    put(file, `export const v = '${b}'\n`)
    git('add', '-A')
    git('commit', '-q', '-m', trailer ? `feat: ${b}\n\n${trailer}` : `feat: ${b}`)
  }
  git('checkout', '-q', 'main')
  return { base: git('rev-parse', 'main'), sha: (b: string) => git('rev-parse', b), repo }
}

const NOTE = 'landing tip abc on def: R3-05 review missing'

describe('landingReviewDecision: lone kernel-lane member', () => {
  test('wrongly blamed: beside a non-kernel member, a failed group review re-gates it solo', t => {
    const env = setup(t, {
      kern: { file: LISTED, trailer: 'Post-review: pending r-1' },
      plain: { file: 'src/plain.ts', trailer: 'Reviewed-by: someone' },
    })
    const members = ['kern', 'plain'].map(name => ({ name, sha: env.sha(name) }))
    const d = landingReviewDecision({
      repo: env.repo,
      baseSha: env.base,
      tip: members[0]!.sha,
      members,
      note: NOTE,
    })
    assert.equal(d.kind, 'settle')
    if (d.kind !== 'settle') return
    assert.ok(!d.blocked.some(m => m.name === 'kern'), 'the kernel member is NOT wrongly blocked')
    assert.deepEqual(d.blocked, [], 'the group verdict is not the kernel member own verdict')
    assert.deepEqual(
      d.solo.map(m => m.name),
      ['kern'],
    )
    assert.deepEqual(
      d.clean.map(m => m.name),
      ['plain'],
    )
  })

  test('truly solo: the only member of the batch, a failed review blocks it', t => {
    const env = setup(t, { kern: { file: LISTED, trailer: 'Post-review: pending r-1' } })
    const members = [{ name: 'kern', sha: env.sha('kern') }]
    const d = landingReviewDecision({
      repo: env.repo,
      baseSha: env.base,
      tip: members[0]!.sha,
      members,
      note: NOTE,
    })
    assert.equal(d.kind, 'settle')
    if (d.kind !== 'settle') return
    assert.deepEqual(
      d.blocked.map(m => m.name),
      ['kern'],
    )
    assert.equal(d.blockNote, NOTE)
    assert.deepEqual(d.solo, [])
    assert.deepEqual(d.clean, [])
  })
})
