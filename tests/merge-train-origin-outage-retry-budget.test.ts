/**
 * Origin outage vs the merge-train re-queue budget. A landing push origin refuses (transport: offline / auth /
 * timeout) is a typed landing incident (lib/merge-batch-push-incident.mts) that halts landings "until a push
 * reaches origin" — so it must not be charged to the ticket. Drives the real queue (enqueue -> claim ->
 * applyBatchResults) and merge-batch `--push` (real git push / fetch, stub gate) against a real repo whose origin is
 * unreachable for MAX_ATTEMPTS consume cycles: the ticket must still be claimable, and land once origin is back.
 * Clean twin: with a healthy origin the same cycle lands the ticket on the first claim.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'outage-test',
  GIT_AUTHOR_EMAIL: 'outage@test.local',
  GIT_COMMITTER_NAME: 'outage-test',
  GIT_COMMITTER_EMAIL: 'outage@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
type Entry = {
  branch: string
  sha: string
  state: string
  status: string | null
  reason: string
  note?: string
}

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Repo with ticket branch `b1` off main, a bare origin at main, and a toggle that makes origin unreachable. */
function setup(t: TestContext) {
  const repo = tmp(t, 'kovo-outage-repo-')
  const stateDir = tmp(t, 'kovo-outage-state-')
  const origin = join(tmp(t, 'kovo-outage-origin-'), 'origin.git')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'maintenance.auto', 'false')
  git('config', 'gc.auto', '0')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'b1', 'main')
  writeFileSync(join(repo, 'b1.txt'), 'b1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'b1')
  git('checkout', '-q', 'main')
  assert.equal(spawnSync('git', ['init', '-q', '--bare', origin], { env: GIT_ENV }).status, 0)
  git('remote', 'add', 'origin', origin)
  git('push', '-q', 'origin', 'main')
  // Outage: origin's URL points nowhere (push + fetch both fail with no ref status -> `transport`).
  const reachable = (on: boolean) =>
    git('remote', 'set-url', 'origin', on ? origin : join(stateDir, 'unreachable.git'))
  return { repo, stateDir, git, reachable, queue: join(stateDir, 'merge-train-queue.json') }
}

/** One consume cycle: claim -> merge-batch `--push` (real git push/fetch, stub gate) -> settle the verdicts. */
async function consumeCycle(t: TestContext, env: ReturnType<typeof setup>) {
  const claimed = q.dequeueReadyBatch({ file: env.queue, soloSlots: 4 })
  if (!claimed.length) return null
  const prevLock = process.env.KOVO_MERGE_LOCK_DIR
  t.after(() => {
    if (prevLock === undefined) delete process.env.KOVO_MERGE_LOCK_DIR
    else process.env.KOVO_MERGE_LOCK_DIR = prevLock
  })
  process.env.KOVO_MERGE_LOCK_DIR = join(tmp(t, 'kovo-outage-lock-'), 'merge.lock')
  const s = await mb.runMergeBatch(
    {
      repo: env.repo,
      base: 'main',
      remoteGate: 'off',
      stateDir: env.stateDir,
      branches: claimed.map((c: Entry) => c.branch),
      push: true,
      opusReview: false,
    },
    {
      gate: async () => ({ ok: true, host: 'mock' }),
      runHook: (cmd: string, args: string[], o: { cwd: string }) =>
        spawnSync(cmd, args, { cwd: o.cwd, encoding: 'utf8', env: GIT_ENV }),
      skipSync: true,
      kernelReview: () => ({ ok: true }),
      landingChecks: async () => ({ ok: true }),
      rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
    },
  )
  assert.ok(Array.isArray(s.results), `merge-batch summary: ${JSON.stringify(s)}`)
  q.applyBatchResults(claimed, s.results, {
    file: env.queue,
    mainSha: env.git('rev-parse', 'main'),
  })
  return s.results as Entry[]
}

const ticket = (env: ReturnType<typeof setup>): Entry =>
  q.readQueue(env.queue).entries.find((e: Entry) => e.branch === 'b1')

test('origin outage across MAX_ATTEMPTS consume cycles never fails the ticket; it lands once origin is back', async t => {
  const env = setup(t)
  q.enqueueBranch({ branch: 'b1', sha: env.git('rev-parse', 'b1') }, { file: env.queue })
  env.reachable(false)
  for (let cycle = 1; cycle <= q.MAX_ATTEMPTS; cycle++) {
    const results = await consumeCycle(t, env)
    assert.ok(
      results,
      `cycle ${cycle}: b1 must still be claimable during the outage (${JSON.stringify(ticket(env))})`,
    )
    assert.equal(results[0].status, 'FF_FAILED')
    assert.match(String(results[0].note ?? ''), /LANDING_PUSH_BLOCKED reason=transport/)
    const e = ticket(env)
    assert.notEqual(
      e.state,
      'failed',
      `cycle ${cycle}: a transport push incident spent the re-queue budget -> ${e.state}/${e.status}: ${e.reason}`,
    )
  }
  env.reachable(true) // origin recovers: the parked ticket lands on the next cycle
  const results = await consumeCycle(t, env)
  assert.equal(results?.[0]?.status, 'MERGED')
  assert.equal(ticket(env).state, 'landed')
})

test('clean twin: a healthy origin lands the ticket on the first consume cycle', async t => {
  const env = setup(t)
  q.enqueueBranch({ branch: 'b1', sha: env.git('rev-parse', 'b1') }, { file: env.queue })
  const results = await consumeCycle(t, env)
  assert.equal(results?.[0]?.status, 'MERGED')
  assert.equal(ticket(env).state, 'landed')
})
