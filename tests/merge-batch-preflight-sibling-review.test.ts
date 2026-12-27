/**
 * Preflight R3-05 review of a multi-member batch: member N is reviewed on `pre`, which already carries the merges of
 * earlier siblings that passed. A refusal caused only by a sibling's history (e.g. its accepted post-review closure)
 * must re-queue the member (GATE_UNAVAILABLE), never park it as BLOCKED_KERNEL_REVIEW, because the sibling may never
 * land; a refusal that reproduces solo on the batch base stays terminal. (post-merge review pmr-63eab3527bba)
 * Hermetic: real temp git repo + real runMergeBatch; injected kernel review + gate. No network, no real LLM.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const { KERNEL_MANIFEST_REL } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'kovo-dispatch-kernel-review.mjs')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'preflight-test',
  GIT_AUTHOR_EMAIL: 'preflight@test.local',
  GIT_COMMITTER_NAME: 'preflight-test',
  GIT_COMMITTER_EMAIL: 'preflight@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const CLOSURE = 'closures/rev-a.txt'
type Row = { branch: string; status: string; note?: string }
type ReviewReq = { repo: string; worktree: string; base: string; branch: string }

/** main + `closure-b1` (brings an accepted closure) + `tests-b2` (test-only, no kernel-lane path). */
function scratchRepo(t: { after: (fn: () => void) => void }) {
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
  commit({ 'src/lib.ts': 'export const v = 1\n', [KERNEL_MANIFEST_REL]: `${manifest}\n` }, 'root')
  git('checkout', '-q', '-b', 'closure-b1')
  commit({ [CLOSURE]: 'case-a\n' }, 'closes post review rev-a')
  git('checkout', '-q', 'main')
  git('checkout', '-q', '-b', 'tests-b2')
  commit({ 'tests/fixtures/case-a.json': '{}\n' }, 'test-only change to case-a')
  git('checkout', '-q', 'main')
  return { repo, stateDir }
}

/** True when commit `base` carries the sibling's closure file. */
const hasClosure = (repo: string, base: string) =>
  spawnSync('git', ['cat-file', '-e', `${base}:${CLOSURE}`], { cwd: repo, env: GIT_ENV }).status ===
  0

async function runBatch(
  repo: string,
  stateDir: string,
  kernelReview: (r: ReviewReq) => Record<string, unknown>,
) {
  const reviews: { branch: string; base: string }[] = []
  const realWrite = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  try {
    const s = await mb.runMergeBatch(
      {
        repo,
        branches: ['closure-b1', 'tests-b2'],
        base: 'main',
        remoteGate: 'off',
        stateDir,
        opusReview: false,
      },
      {
        gate: async () => ({ ok: true }),
        kernelReview: (r: ReviewReq) => {
          reviews.push({ branch: r.branch, base: r.base })
          return kernelReview(r)
        },
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
      },
    )
    const row = (b: string) => s.results.find((r: Row) => r.branch === b) as Row | undefined
    return { reviews, b1: row('closure-b1'), b2: row('tests-b2') }
  } finally {
    process.stderr.write = realWrite
  }
}

test('a refusal caused only by an earlier sibling re-queues the member (GATE_UNAVAILABLE), never parks it', async t => {
  const { repo, stateDir } = scratchRepo(t)
  const main = spawnSync('git', ['rev-parse', 'main'], {
    cwd: repo,
    encoding: 'utf8',
  }).stdout.trim()
  const { reviews, b2 } = await runBatch(repo, stateDir, r =>
    r.branch === 'tests-b2' && hasClosure(repo, r.base)
      ? { kind: 'violation', note: 'case-a is cited by the accepted closure of rev-a' }
      : { kind: 'pass' },
  )
  assert.equal(b2?.status, 'GATE_UNAVAILABLE', JSON.stringify(b2))
  assert.match(b2?.note ?? '', /earlier batch siblings/)
  const solo = reviews.filter(r => r.branch === 'tests-b2' && r.base === main)
  assert.equal(solo.length, 1, 'tests-b2 is re-reviewed solo on the batch base before any block')
})

test('a refusal that reproduces solo on the batch base stays terminal BLOCKED_KERNEL_REVIEW', async t => {
  const { repo, stateDir } = scratchRepo(t)
  const { b1, b2 } = await runBatch(repo, stateDir, r =>
    r.branch === 'tests-b2' ? { kind: 'violation', note: 'own refusal' } : { kind: 'pass' },
  )
  assert.equal(b2?.status, 'BLOCKED_KERNEL_REVIEW', JSON.stringify(b2))
  assert.equal(b2?.note, 'own refusal')
  assert.notEqual(b1?.status, 'BLOCKED_KERNEL_REVIEW')
})

test('a solo re-review that never ran re-queues with its fault, never blames', async t => {
  const { repo, stateDir } = scratchRepo(t)
  const { b2 } = await runBatch(repo, stateDir, r => {
    if (r.branch !== 'tests-b2') return { kind: 'pass' }
    return hasClosure(repo, r.base)
      ? { kind: 'violation', note: 'sibling refusal' }
      : { kind: 'infra_fault', ok: false, fault: 'no_verdict', note: 'review child timed out' }
  })
  assert.equal(b2?.status, 'GATE_UNAVAILABLE', JSON.stringify(b2))
  assert.match(b2?.note ?? '', /solo re-review faulted/)
})
