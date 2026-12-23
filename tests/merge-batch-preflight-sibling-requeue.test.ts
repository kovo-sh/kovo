/**
 * Preflight R3-05 settlement: a member refused only on top of earlier batch siblings (its solo merge on the batch
 * base conflicts, or its solo review passes) re-queues WITHOUT an infra charge on its own head: the row names no
 * head, so settleRow keeps `infraFaults` as it was and the branch never reaches `infra retry budget exhausted`.
 * A genuine solo re-check fault (here: the solo re-merge's git exits 128) stays charged to the head.
 * Hermetic: real temp git repos + real runMergeBatch / settlePreflightViolation; injected kernel review + gate.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (rel: string) => import(pathToFileURL(join(REPO_ROOT, 'scripts', rel)).href)
const mb = await lib('merge-batch.mjs')
const { settleRow, faultClass, RETRY_BUDGET } = await lib('lib/merge-infra-verdict.mts')
const { settlePreflightViolation } = await lib('lib/merge-batch-preflight-review.mts')
const { KERNEL_MANIFEST_REL } = await lib('lib/kovo-dispatch-kernel-review.mjs')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'preflight-test',
  GIT_AUTHOR_EMAIL: 'preflight@test.local',
  GIT_COMMITTER_NAME: 'preflight-test',
  GIT_COMMITTER_EMAIL: 'preflight@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const REFUSAL = 'Corpus case "case-a" is cited by an accepted post-review closure'

type Row = {
  branch: string
  status: string
  sha?: string
  note?: string
  outcome?: string
  fault?: string
}
type ReviewReq = { base: string; branch: string }

/**
 * Temp repo: `main` (M0 -> M1) plus sibling `branch-a` and member `branch-b`. `soloConflict`: `branch-b` forks at M0
 * and writes the value `branch-a` writes, so it merges cleanly on top of `branch-a` but conflicts with M1 alone.
 */
function scratchRepo(t: { after: (fn: () => void) => void }, soloConflict: boolean) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-preflight-sibling-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-preflight-sibling-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  const manifest = JSON.stringify({ files: ['src/server/kernel/oracle-a.ts'] })
  commit({ 'src/shared.ts': 'export const v = 0\n', [KERNEL_MANIFEST_REL]: `${manifest}\n` }, 'M0')
  const m0 = git('rev-parse', 'HEAD')
  commit({ 'src/shared.ts': 'export const v = 1\n' }, 'M1')
  git('checkout', '-q', '-b', 'branch-a')
  commit(
    soloConflict ? { 'src/shared.ts': 'export const v = 2\n' } : { 'src/a.ts': 'a\n' },
    'sibling a',
  )
  git('checkout', '-q', '-b', 'branch-b', soloConflict ? m0 : 'main')
  commit(
    soloConflict ? { 'src/shared.ts': 'export const v = 2\n' } : { 'src/b.ts': 'b\n' },
    'member b',
  )
  git('checkout', '-q', 'main')
  return { repo, stateDir, mainSha: git('rev-parse', 'main') }
}

/** Run one batch [branch-a, branch-b]; branch-b's review refuses on any base other than the batch base. */
async function runBatch(repo: string, stateDir: string, mainSha: string) {
  const reviews: ReviewReq[] = []
  const realWrite = process.stderr.write
  let stderr = ''
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += String(chunk)
    return true
  }) as typeof process.stderr.write
  try {
    const s = await mb.runMergeBatch(
      {
        repo,
        branches: ['branch-a', 'branch-b'],
        base: 'main',
        remoteGate: 'off',
        stateDir,
        opusReview: false,
      },
      {
        gate: async () => ({ ok: true }),
        kernelReview: (r: ReviewReq) => {
          reviews.push({ base: r.base, branch: r.branch })
          return r.branch === 'branch-b' && r.base !== mainSha
            ? { kind: 'violation', note: REFUSAL }
            : { kind: 'pass' }
        },
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
      },
    )
    const row = s.results.find((r: Row) => r.branch === 'branch-b') as Row
    return { row, reviews, stderr }
  } finally {
    process.stderr.write = realWrite
  }
}

/** The row re-queues free: an infra retry that keeps the head's charged count (even one short of RETRY_BUDGET). */
function assertUncharged(row: Row) {
  assert.equal(row.status, 'GATE_UNAVAILABLE')
  assert.equal(row.outcome, 'infra_fault')
  assert.equal(row.sha, '', 'a sibling-caused refusal names no head')
  assert.deepEqual(settleRow(row, RETRY_BUDGET - 1), {
    kind: 'infra_retry',
    infraFaults: RETRY_BUDGET - 1,
  })
  assert.match(row.note ?? '', /earlier batch siblings/)
  assert.ok(row.note?.includes(REFUSAL), 'the requeue note names the sibling-side refusal')
}

test('solo conflict: a member that only merges on top of its siblings re-queues with no infra charge', async t => {
  const { repo, stateDir, mainSha } = scratchRepo(t, true)
  const { row, reviews } = await runBatch(repo, stateDir, mainSha)
  assertUncharged(row)
  assert.match(row.note ?? '', /solo merge conflicts/)
  assert.ok(
    !reviews.some(r => r.branch === 'branch-b' && r.base === mainSha),
    'no solo review after a solo conflict',
  )
})

test('solo review pass: a member refused only on top of its siblings re-queues with no infra charge', async t => {
  const { repo, stateDir, mainSha } = scratchRepo(t, false)
  const { row, reviews, stderr } = await runBatch(repo, stateDir, mainSha)
  assertUncharged(row)
  assert.match(row.note ?? '', /solo review passes/)
  assert.ok(
    reviews.some(r => r.branch === 'branch-b' && r.base === mainSha),
    'solo re-review ran',
  )
  assert.match(
    stderr,
    /MERGE_INFRA_FAULT site=preflight_review fault=no_verdict branches=branch-b /,
  )
})

test('a solo re-merge fault stays charged to the head', async t => {
  const { repo, mainSha } = scratchRepo(t, false)
  const wt = mkdtempSync(join(tmpdir(), 'kovo-preflight-sibling-wt-'))
  rmSync(wt, { recursive: true, force: true })
  t.after(() => {
    spawnSync('git', ['worktree', 'remove', '--force', wt], { cwd: repo, env: GIT_ENV })
    rmSync(wt, { recursive: true, force: true })
  })
  const git = (cwd: string, ...args: string[]) =>
    spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV }).stdout.trim()
  git(repo, 'worktree', 'add', '-q', '--detach', wt, mainSha)
  git(wt, 'merge', '--no-edit', '-q', 'branch-a')
  const pre = git(wt, 'rev-parse', 'HEAD')
  const member = { name: 'branch-b', sha: git(repo, 'rev-parse', 'branch-b') }
  const d = await settlePreflightViolation({
    repo,
    worktree: wt,
    startBase: mainSha,
    pre,
    member,
    // Only the re-merge reads `env`: a missing git dir makes it exit 128 (a fault, never a conflict verdict).
    env: { ...GIT_ENV, GIT_DIR: join(wt, 'missing-git-dir') },
    note: REFUSAL,
    kernelReview: () => assert.fail('a faulted re-merge never reaches the solo review'),
  })
  assert.equal(d.kind, 'requeue')
  assert.equal(faultClass(d.fault), 'head')
  assert.match(d.note, /solo re-merge faulted/)
  assert.equal(git(wt, 'rev-parse', 'HEAD'), pre, 'worktree is back on `pre`')
  const row = { outcome: 'infra_fault', fault: d.fault, sha: member.sha }
  assert.deepEqual(settleRow(row, RETRY_BUDGET - 1), {
    kind: 'infra_exhausted',
    infraFaults: RETRY_BUDGET,
  })
})
