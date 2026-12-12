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
import { partitionKernelMembers } from '../scripts/lib/merge-batch-kernel-isolation.mts'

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
      rerunOnBase: async () => ({ ok: true, failedCases: {}, error: '' }),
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

describe('merge-batch landing-tip kernel review isolates group members', () => {
  test('only the kernel-lane member is blocked; the non-kernel member re-gates solo and lands', async t => {
    const env = setup(t, { kern: LISTED, plain: 'src/plain.ts' })
    const { calls, review } = groupRejects()
    const { s, row } = await runBatch(env, ['kern', 'plain'], review)
    assert.equal(row('kern').status, 'BLOCKED_KERNEL_REVIEW')
    assert.match(row('kern').note, /landing tip .* R3-05 review missing/)
    assert.deepEqual(s.merged, ['plain'])
    assert.ok(calls.includes('kern,plain'), 'the group landing tip was reviewed')
    assert.equal(calls.at(-1), 'plain', 'the clean member was re-reviewed on its own solo tip')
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
