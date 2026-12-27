/**
 * Preflight R3-05 review status: a `violation` is a verdict the checker returned, so it is terminal
 * (BLOCKED_KERNEL_REVIEW) even for a branch with no kernel-lane path, e.g. a test-only revert refused because a
 * corpus case it touches is cited by an accepted post-review closure. It used to settle GATE_UNAVAILABLE (transient),
 * and the red-revert landing re-ran the same deterministic refusal until its lock-wait budget ran out. Only
 * `infra_fault` (the checker never ran) stays transient.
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
const { preflightReviewStatus } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-batch-gate-exit.mts')).href
)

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
const REFUSAL =
  'Corpus case "case-a" is cited by the accepted "Reviewed-by:" closure of kernel post-review "rev-a"'

type Row = { branch: string; status: string; note?: string }
type Review = () => Record<string, unknown>

/** Temp repo on `main` + a test-only branch `revert-a` (no kernel-lane path) + a state dir, removed after the test. */
function scratchRepo(t: { after: (fn: () => void) => void }) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-preflight-review-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-preflight-review-state-'))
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
  // A readable kernel manifest: the branch below is classified (no kernel-lane path), never blocked fail-closed.
  const manifest = JSON.stringify({ files: ['src/server/kernel/oracle-a.ts'] })
  commit({ 'src/lib.ts': 'export const v = 1\n', [KERNEL_MANIFEST_REL]: `${manifest}\n` }, 'root')
  git('checkout', '-q', '-b', 'revert-a')
  commit({ 'tests/fixtures/case-a.json': '{}\n' }, 'revert test-only landing')
  git('checkout', '-q', 'main')
  return { repo, stateDir }
}

async function runBatch(repo: string, stateDir: string, kernelReview: Review) {
  const gated: string[][] = []
  const realWrite = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  try {
    const s = await mb.runMergeBatch(
      {
        repo,
        branches: ['revert-a'],
        base: 'main',
        remoteGate: 'off',
        stateDir,
        opusReview: false,
      },
      {
        gate: async ({ branches }: { branches: string[] }) => {
          gated.push(branches)
          return { ok: true }
        },
        kernelReview,
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
      },
    )
    return { gated, row: s.results.find((r: Row) => r.branch === 'revert-a') as Row | undefined }
  } finally {
    process.stderr.write = realWrite
  }
}

test('a preflight violation on a non-kernel-lane branch is terminal BLOCKED_KERNEL_REVIEW, never GATE_UNAVAILABLE', async t => {
  const { repo, stateDir } = scratchRepo(t)
  const { gated, row } = await runBatch(repo, stateDir, () => ({
    kind: 'violation',
    note: REFUSAL,
  }))
  assert.deepEqual(gated, [], 'a refused branch never reaches the gate')
  assert.equal(row?.status, 'BLOCKED_KERNEL_REVIEW')
  assert.match(row?.note ?? '', /cited by the accepted "Reviewed-by:" closure/)
})

test('a checker that never ran (infra_fault) stays transient GATE_UNAVAILABLE', async t => {
  const { repo, stateDir } = scratchRepo(t)
  const { gated, row } = await runBatch(repo, stateDir, () => ({
    kind: 'infra_fault',
    fault: 'no_verdict',
    note: 'review child timed out',
  }))
  assert.deepEqual(gated, [])
  assert.equal(row?.status, 'GATE_UNAVAILABLE')
})

test('preflightReviewStatus: a violation is terminal; an empty note gets the R3-05 block reason', () => {
  assert.deepEqual(preflightReviewStatus({ note: REFUSAL }), {
    status: 'BLOCKED_KERNEL_REVIEW',
    note: REFUSAL,
  })
  assert.deepEqual(preflightReviewStatus({ note: '' }), {
    status: 'BLOCKED_KERNEL_REVIEW',
    note: 'independent kernel review lane (R3-05) required',
  })
})
