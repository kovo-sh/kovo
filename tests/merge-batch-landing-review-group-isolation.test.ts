/**
 * scripts/merge-batch.mjs: a failed R3-05 review of a multi-member landing tip blocks ONLY the members whose own
 * diff touches the kernel lane (manifest read from the landing tip ∪ src/server/kernel/** ∪ the manifest); the
 * other members are not to blame and re-gate solo. A review failure with no kernel-lane member is a review fault
 * (GATE_UNAVAILABLE), never a block and never a re-roll loop.
 *
 * Hermetic: real temp git repo + the real partition (git diff / git show). The review is injected so the group
 * landing fails while each preflight (single-branch) review passes — the reproduced P1 shape.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  landingReviewDecision,
  partitionKernelMembers,
} from '../scripts/lib/merge-batch-kernel-isolation.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const MANIFEST = 'scripts/kernel-manifest.json'
const LISTED = 'src/server/verify/listed-oracle.ts'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'review-iso-test',
  GIT_AUTHOR_EMAIL: 'review@test.local',
  GIT_COMMITTER_NAME: 'review-iso-test',
  GIT_COMMITTER_EMAIL: 'review@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

type Env = { repo: string; stateDir: string; git: (...a: string[]) => string }
type Row = { branch: string; status: string; note: string }
type ReviewReq = { worktree: string; base: string; branch: string }

function setup(t: TestContext, branches: Record<string, string>): Env {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-review-iso-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-review-iso-state-'))
  t.after(() => [repo, stateDir].forEach(d => rmSync(d, { recursive: true, force: true })))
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
  for (const [b, file] of Object.entries(branches)) {
    git('checkout', '-q', '-b', b, 'main')
    put(file, `export const v = '${b}'\n`)
    git('add', '-A')
    git('commit', '-q', '-m', `feat: ${b}`)
  }
  git('checkout', '-q', 'main')
  return { repo, stateDir, git }
}

async function runBatch(
  env: Env,
  branches: string[],
  review: (r: ReviewReq) => { ok: boolean; note?: string },
) {
  const s = await mb.runMergeBatch(
    {
      repo: env.repo,
      base: 'main',
      remoteGate: 'off',
      stateDir: env.stateDir,
      branches,
      opusReview: false,
    },
    {
      gate: async () => ({ ok: true }),
      kernelReview: review,
      landingChecks: async () => ({ ok: true, reason: '' }),
      rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
      postMergeReview: () => ({ started: false, skipped: 'test' }),
      skipSync: true,
    },
  )
  const row = (b: string) => s.results.find((r: Row) => r.branch === b) as Row
  return { s, row }
}

/** Every multi-member landing review fails (group-only R3-05 rejection); single-branch reviews pass. */
function groupRejects() {
  const calls: string[] = []
  return {
    calls,
    review: ({ branch }: ReviewReq) => {
      calls.push(branch)
      return branch.includes(',') ? { ok: false, note: 'R3-05 review missing' } : { ok: true }
    },
  }
}

/**
 * Group landing reviews fail; `offender` fails every review after its own preflight (a cosmetic claim that fails
 * the AST check on its own range too); every other single-branch review passes.
 */
function offenderRejects(offender: string) {
  const calls: string[] = []
  return {
    calls,
    review: ({ branch }: ReviewReq) => {
      const seen = calls.filter(c => c === branch).length
      calls.push(branch)
      if (branch.includes(','))
        return { ok: false, note: 'Kernel-cosmetic AST verification failed' }
      return branch === offender && seen > 0
        ? { ok: false, note: 'Kernel-cosmetic AST verification failed (solo)' }
        : { ok: true }
    },
  }
}

describe('merge-batch landing-tip kernel review isolates group members', () => {
  test('a group of two kernel-lane members re-gates both solo; only the offender is blocked', async t => {
    const env = setup(t, { offender: LISTED, pending: 'src/server/kernel/pending-oracle.ts' })
    const { calls, review } = offenderRejects('offender')
    const { s, row } = await runBatch(env, ['offender', 'pending'], review)
    assert.equal(row('offender').status, 'BLOCKED_KERNEL_REVIEW', row('offender').note)
    assert.match(
      row('offender').note,
      /landing tip .* \(solo\)/,
      'blocked on its own solo landing review',
    )
    assert.deepEqual(s.merged, ['pending'])
    assert.ok(calls.includes('offender,pending'), 'the group landing tip was reviewed')
    assert.equal(
      calls.filter(c => c === 'offender').length,
      2,
      'offender: preflight + its own solo landing',
    )
    assert.equal(
      calls.filter(c => c === 'pending').length,
      2,
      'pending: preflight + its own solo landing',
    )
    assert.equal(calls.filter(c => c.includes(',')).length, 1, 'kernel solos are never re-grouped')
  })

  test('a lone kernel-lane member with a landing-review violation is blocked at once, never re-gated', async t => {
    const env = setup(t, { kern: LISTED })
    const { calls, review } = offenderRejects('kern')
    const { s, row } = await runBatch(env, ['kern'], review)
    assert.equal(row('kern').status, 'BLOCKED_KERNEL_REVIEW')
    assert.deepEqual(s.merged, [])
    assert.deepEqual(calls, ['kern', 'kern'], 'preflight + one landing review, no solo re-gate')
  })

  test('fail closed: with two kernel-lane members an unreadable member diff is blocked, the other re-gates', async t => {
    const env = setup(t, { kern: LISTED, plain: 'src/plain.ts' })
    const base = env.git('rev-parse', 'main')
    const members = [
      { name: 'kern', sha: env.git('rev-parse', 'kern') },
      { name: 'ghost', sha: 'f'.repeat(40) },
      { name: 'plain', sha: env.git('rev-parse', 'plain') },
    ]
    const d = landingReviewDecision({
      repo: env.repo,
      baseSha: base,
      tip: members[0]!.sha,
      members,
      note: 'n',
    })
    assert.equal(d.kind, 'settle')
    if (d.kind !== 'settle') return
    assert.deepEqual(
      d.blocked.map(m => m.name),
      ['ghost'],
    )
    assert.match(d.blockNote, /member diff unreadable/)
    assert.deepEqual(
      d.solo.map(m => m.name),
      ['kern'],
    )
    assert.deepEqual(
      d.clean.map(m => m.name),
      ['plain'],
    )
  })

  test('a lone kernel-lane member beside a clean sibling re-gates solo; both land on their own reviews', async t => {
    const env = setup(t, { kern: LISTED, plain: 'src/plain.ts' })
    const { calls, review } = groupRejects()
    const { s } = await runBatch(env, ['kern', 'plain'], review)
    assert.deepEqual([...s.merged].sort(), ['kern', 'plain'])
    assert.ok(calls.includes('kern,plain'), 'the group landing tip was reviewed')
    assert.equal(
      calls.filter(c => c === 'kern').length,
      2,
      'kern: preflight + its own solo landing',
    )
    assert.equal(calls.at(-1), 'plain', 'the clean member was re-reviewed on its own solo tip')
  })

  test('a lone kernel-lane member that fails its own solo review is blocked; the clean sibling lands', async t => {
    const env = setup(t, { kern: LISTED, plain: 'src/plain.ts' })
    const { review } = offenderRejects('kern')
    const { s, row } = await runBatch(env, ['kern', 'plain'], review)
    assert.equal(row('kern').status, 'BLOCKED_KERNEL_REVIEW')
    assert.match(
      row('kern').note,
      /landing tip .* \(solo\)/,
      'blocked on its own solo landing review',
    )
    assert.deepEqual(s.merged, ['plain'])
  })

  test('src/server/kernel/** and the manifest itself count as kernel lane', async t => {
    const env = setup(t, {
      kdir: 'src/server/kernel/new-oracle.ts',
      man: MANIFEST,
      plain: 'src/p.ts',
    })
    const base = env.git('rev-parse', 'main')
    const members = ['kdir', 'man', 'plain'].map(name => ({
      name,
      sha: env.git('rev-parse', name),
    }))
    const iso = partitionKernelMembers({
      repo: env.repo,
      baseSha: base,
      tip: members[0]!.sha,
      members,
    })
    assert.deepEqual(
      iso.kernel.map(m => m.name),
      ['kdir', 'man'],
    )
    assert.deepEqual(
      iso.clean.map(m => m.name),
      ['plain'],
    )
    assert.equal(iso.failClosed, '')
  })

  test('fail closed: an unreadable tip manifest blocks every member', async t => {
    const env = setup(t, { a: 'src/a.ts', b: 'src/b.ts' })
    env.git('checkout', '-q', '-b', 'nomanifest', 'main')
    env.git('rm', '-q', MANIFEST)
    env.git('commit', '-q', '-m', 'drop manifest')
    const members = ['a', 'b'].map(name => ({ name, sha: env.git('rev-parse', name) }))
    const iso = partitionKernelMembers({
      repo: env.repo,
      baseSha: env.git('rev-parse', 'main'),
      tip: env.git('rev-parse', 'nomanifest'),
      members,
    })
    assert.deepEqual(
      iso.kernel.map(m => m.name),
      ['a', 'b'],
    )
    assert.match(iso.failClosed, /kernel manifest unreadable/)
  })

  test('a group review failure with no kernel-lane member is a review fault: GATE_UNAVAILABLE, no block', async t => {
    const env = setup(t, { a: 'src/a.ts', b: 'src/b.ts' })
    const { review } = groupRejects()
    const { s, row } = await runBatch(env, ['a', 'b'], review)
    assert.deepEqual(s.merged, [])
    for (const b of ['a', 'b'])
      assert.equal(row(b).status, 'GATE_UNAVAILABLE', `${b}: ${row(b).note}`)
  })

  test('clean twin: a passing group review lands every member together', async t => {
    const env = setup(t, { kern: LISTED, plain: 'src/plain.ts' })
    const { s } = await runBatch(env, ['kern', 'plain'], () => ({ ok: true }))
    assert.deepEqual([...s.merged].sort(), ['kern', 'plain'])
  })
})
