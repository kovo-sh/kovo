/**
 * scripts/merge-batch.mjs `land()`: a SOLO landing-tip R3-05 review failure goes through the same kernel-lane
 * partition as a multi-member group. A solo member whose diff touches no kernel-lane path cannot be what the
 * review rejected: the review faulted (nobody to blame) -> retryable GATE_UNAVAILABLE, never the terminal
 * BLOCKED_KERNEL_REVIEW. A solo kernel-lane member is still blocked (clean twin).
 *
 * Hermetic: real temp git repo + the real partition. The preflight review passes; only the landing-tip
 * review (second call) fails, the reproduced shape of a review that faulted at landing.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const MANIFEST = 'scripts/kernel-manifest.json'
const LISTED = 'src/server/verify/listed-oracle.ts'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
type Row = { branch: string; status: string; note: string }

async function soloLanding(t: TestContext, file: string) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-solo-review-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-solo-review-state-'))
  t.after(() => [repo, stateDir].forEach(d => rmSync(d, { recursive: true, force: true })))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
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
  git('checkout', '-q', '-b', 'solo')
  put(file, "export const v = 'solo'\n")
  git('add', '-A')
  git('commit', '-q', '-m', 'feat: solo')
  git('checkout', '-q', 'main')
  let calls = 0
  const s = await mb.runMergeBatch(
    { repo, base: 'main', remoteGate: 'off', stateDir, branches: ['solo'], opusReview: false },
    {
      gate: async () => ({ ok: true }),
      // preflight passes; the landing-tip review faults (e.g. checker child timed out)
      kernelReview: () =>
        ++calls === 1 ? { ok: true } : { ok: false, note: 'check-kernel-review: timed out' },
      landingChecks: async () => ({ ok: true, reason: '' }),
      rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
      postMergeReview: () => ({ started: false, skipped: 'test' }),
      skipSync: true,
    },
  )
  assert.equal(calls, 2, 'preflight + landing-tip review')
  return { s, row: s.results.find((r: Row) => r.branch === 'solo') as Row }
}

test('solo non-kernel landing-tip review fault -> GATE_UNAVAILABLE (retryable), never BLOCKED_KERNEL_REVIEW', async t => {
  const { s, row } = await soloLanding(t, 'src/plain.ts')
  assert.equal(row.status, 'GATE_UNAVAILABLE', row.note)
  assert.match(row.note, /landing tip .* timed out/)
  assert.deepEqual(s.merged, [])
})

test('clean twin: a solo kernel-lane member rejected at the landing tip stays BLOCKED_KERNEL_REVIEW', async t => {
  const { s, row } = await soloLanding(t, LISTED)
  assert.equal(row.status, 'BLOCKED_KERNEL_REVIEW', row.note)
  assert.deepEqual(s.merged, [])
})
