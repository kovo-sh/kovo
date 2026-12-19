/**
 * Persistent infra fault vs the merge-train re-queue budget. An `infra_fault` merge-batch row re-queues its ticket and
 * refunds the attempt the claim spent (merge-train-queue.mjs verdictPatch), so a fault the branch ITSELF causes on
 * every run (a test that hangs the gate into exit 124, a deterministic reviewer violation on a non-kernel-lane diff ->
 * GATE_UNAVAILABLE) must still be bounded: after well past MAX_ATTEMPTS consume cycles the ticket must leave the
 * live queue instead of being re-claimed forever (and pinning every innocent co-batched member with it).
 * Drives the real queue (enqueue -> claim -> applyBatchResults) and the real merge-batch against a real repo; the
 * gate stub returns the production gateOutcome() of a timed-out gate (rc 124).
 * Clean twin: a transient fault (one timeout, then a pass) still lands without spending the budget.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const gx = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-batch-gate-exit.mts')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'infra-budget-test',
  GIT_AUTHOR_EMAIL: 'infra-budget@test.local',
  GIT_COMMITTER_NAME: 'infra-budget-test',
  GIT_COMMITTER_EMAIL: 'infra-budget@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
type Entry = {
  branch: string
  sha: string
  state: string
  status: string | null
  reason: string
  attempts?: number
}
type Deps = Record<string, unknown>

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Repo (with a kernel manifest) and non-kernel-lane ticket branch `hangs` off main. */
function setup(t: TestContext) {
  const repo = tmp(t, 'kovo-infra-budget-repo-')
  const stateDir = tmp(t, 'kovo-infra-budget-state-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'maintenance.auto', 'false')
  git('config', 'gc.auto', '0')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  mkdirSync(join(repo, 'scripts'), { recursive: true }) // readable manifest: `hangs.txt` is outside the kernel lane
  writeFileSync(
    join(repo, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ files: ['src/server/kernel/k.ts'] }),
  )
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'hangs', 'main')
  writeFileSync(join(repo, 'hangs.txt'), 'hangs\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'hangs')
  git('checkout', '-q', 'main')
  return { repo, stateDir, git, queue: join(stateDir, 'merge-train-queue.json') }
}

/** One consume cycle: claim -> merge-batch (real compose, injected gate / reviewer) -> settle the verdicts. */
async function consumeCycle(t: TestContext, env: ReturnType<typeof setup>, deps: Deps) {
  const claimed = q.dequeueReadyBatch({ file: env.queue, soloSlots: 4 })
  if (!claimed.length) return null
  const prevLock = process.env.KOVO_MERGE_LOCK_DIR
  t.after(() => {
    if (prevLock === undefined) delete process.env.KOVO_MERGE_LOCK_DIR
    else process.env.KOVO_MERGE_LOCK_DIR = prevLock
  })
  process.env.KOVO_MERGE_LOCK_DIR = join(tmp(t, 'kovo-infra-budget-lock-'), 'merge.lock')
  const s = await mb.runMergeBatch(
    {
      repo: env.repo,
      base: 'main',
      remoteGate: 'off',
      stateDir: env.stateDir,
      branches: claimed.map((c: Entry) => c.branch),
      push: false,
      opusReview: false,
    },
    {
      gate: async () => ({ ok: true, host: 'mock' }),
      skipSync: true,
      kernelReview: () => ({ ok: true }),
      landingChecks: async () => ({ ok: true }),
      rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
      pickSoloFanoutHosts: async () => null,
      pickBisectHosts: async () => null,
      ...deps,
    },
  )
  assert.ok(Array.isArray(s.results), `merge-batch summary: ${JSON.stringify(s)}`)
  q.applyBatchResults(claimed, s.results, {
    file: env.queue,
    mainSha: env.git('rev-parse', 'main'),
  })
  return s.results as (Entry & { outcome?: string; note?: string })[]
}

const ticket = (env: ReturnType<typeof setup>): Entry =>
  q.readQueue(env.queue).entries.find((e: Entry) => e.branch === 'hangs')

/** The production gate result of a gate the branch's own hanging test timed out (`timeout` -> rc 124). */
const timedOutGate = async () => ({ ...gx.gateOutcome(124, 'local'), logPath: '' })

async function assertBounded(t: TestContext, deps: Deps, wantStatus: string) {
  const env = setup(t)
  q.enqueueBranch({ branch: 'hangs', sha: env.git('rev-parse', 'hangs') }, { file: env.queue })
  const cycles = q.MAX_ATTEMPTS * 3
  let claims = 0
  for (let cycle = 1; cycle <= cycles; cycle++) {
    const results = await consumeCycle(t, env, deps)
    if (!results) break
    claims += 1
    assert.equal(results[0].status, wantStatus, JSON.stringify(results[0]))
    assert.equal(results[0].outcome, 'infra_fault', JSON.stringify(results[0]))
  }
  const e = ticket(env)
  assert.ok(
    claims <= q.MAX_ATTEMPTS,
    `a branch-caused ${wantStatus} fault was re-claimed ${claims}x over ${cycles} cycles (MAX_ATTEMPTS=${q.MAX_ATTEMPTS}); ` +
      `ticket still ${e.state} attempts=${e.attempts}: unbounded infra_fault retry`,
  )
  assert.notEqual(e.state, 'queued', `ticket never leaves the live queue: ${JSON.stringify(e)}`)
}

test('a gate the branch times out on every run (rc 124 -> infra_fault) is not re-queued forever', async t => {
  await assertBounded(t, { gate: timedOutGate }, 'GATE_UNAVAILABLE')
})

test('a reviewer that always returns a violation on a non-kernel-lane diff is not re-queued forever', async t => {
  await assertBounded(
    t,
    { kernelReview: () => ({ ok: false, note: 'deterministic reviewer violation' }) },
    'GATE_UNAVAILABLE',
  )
})

test('clean twin: one transient gate timeout, then a pass, lands without failing the ticket', async t => {
  const env = setup(t)
  q.enqueueBranch({ branch: 'hangs', sha: env.git('rev-parse', 'hangs') }, { file: env.queue })
  const first = await consumeCycle(t, env, { gate: timedOutGate })
  assert.equal(first?.[0]?.outcome, 'infra_fault')
  assert.equal(ticket(env).state, 'queued')
  const second = await consumeCycle(t, env, {})
  assert.equal(second?.[0]?.status, 'MERGED', JSON.stringify(second))
  assert.equal(ticket(env).state, 'landed')
})
