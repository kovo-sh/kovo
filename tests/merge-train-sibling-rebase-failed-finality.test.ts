/**
 * Settled-failed finality across the train-side sibling rebase (merge-batch.mjs `settleThenRebase` =
 * merge-train-queue.mjs `applyBatchResults` then merge-train-sibling-rebase.mts `rebaseConflictSiblings`).
 *
 * A CONFLICT_DEFERRED sibling whose re-queue budget is exhausted is written `failed` and the queue lock is released;
 * the sibling rebase then runs merge-tree / commit-tree outside the lock and only re-takes it in `publishRebase`.
 * Any other process (a DAG ticket waiter, the daemon's orphan sweep) that reads the queue file in that window sees a
 * settled `failed` ticket at the claimed head. Contract: a `failed` a reader can observe is final — the waiter's
 * verdict and the queue's end state must agree (the branch ref is not moved and the ticket is not re-queued).
 * Hermetic: temp git repo + temp queue file; the window is observed by wrapping the injected `withQueue` port.
 * The second case pins the fixed order (merge-batch.mjs settleThenRebase): the rebase is decided while the ticket
 * is still the consumer's in-flight claim, so a budget-exhausted sibling that rebases cleanly is never seen failed.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB_DIR = join(REPO_ROOT, 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB_DIR, 'merge-train-queue.mjs')).href)
const { rebaseConflictSiblings } = await import(
  pathToFileURL(join(LIB_DIR, 'merge-train-sibling-rebase.mts')).href
)
const { waitForTicket } = await import(
  pathToFileURL(join(LIB_DIR, 'merge-train-dag-wait.mts')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'finality-test',
  GIT_AUTHOR_EMAIL: 'finality@test.local',
  GIT_COMMITTER_NAME: 'finality-test',
  GIT_COMMITTER_EMAIL: 'finality@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  KOVO_POOL_OFF: '1',
}

interface Ticket {
  branch: string
  sha: string
  state: string
  status: string | null
  attempts: number
  reason: string
  logPath: string | null
  trainRebase?: { from: string[]; to: string; onto: string } | null
}

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setupRepo(t: TestContext) {
  const repo = tmp(t, 'kovo-sibfin-repo-')
  const stateDir = tmp(t, 'kovo-sibfin-state-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', `touch ${file}`)
  }
  git('init', '-q', '-b', 'main')
  commit('README.md', 'base\n')
  commit('scripts/kernel-manifest.json', '{"version":1,"files":["src/server/kernel/example.ts"]}\n')
  const branch = (name: string, file: string) => {
    git('checkout', '-q', '-b', name, 'main')
    commit(file, `${name}\n`)
    git('checkout', '-q', 'main')
    return git('rev-parse', name)
  }
  const file = join(stateDir, 'merge-train-queue.json')
  const ticket = (b: string): Ticket =>
    q.readQueue(file).entries.find((e: Ticket) => e.branch === b)
  return { repo, file, git, branch, ticket }
}

/** One poll-driven DAG waiter over a fixed sequence of observed tickets (merge-train-dag-wait.mts). */
function waitOn(branch: string, sha: string, observed: Ticket[]) {
  let i = 0
  return waitForTicket(branch, sha, {
    readTicket: () => observed[Math.min(i++, observed.length - 1)],
    kick: async () => ({ status: 'DRAINED' }),
    redLock: () => null,
    sweepDriver: () => 'standing consumer',
    outcome: (b: string, status: string, exit: number, note = '') => ({ b, status, exit, note }),
    say: () => {},
    checkCode: () => {},
    now: () => 0,
    sleep: async () => {},
    lockTimeoutMs: 60_000,
    lockPollMs: 1,
    backoffCapMs: 1,
  })
}

test('budget-exhausted CONFLICT_DEFERRED sibling: a failed verdict a waiter observed is never re-queued', async t => {
  const env = setupRepo(t)
  const sib = 'agents/sib'
  const old = env.branch(sib, 'sib.txt')
  // The batch's earlier branch landed: main moved, and the sibling now merges cleanly with it.
  env.branch('agents/landed', 'landed.txt')
  env.git('merge', '-q', '--no-edit', 'agents/landed')
  const mainSha = env.git('rev-parse', 'main')

  q.enqueueBranch({ branch: sib, sha: old }, { file: env.file })
  q.withQueue(env.file, (s: { entries: Ticket[] }) => {
    const e = s.entries.find(x => x.branch === sib)
    if (e) e.attempts = q.MAX_ATTEMPTS - 1 // this claim spends the last re-queue attempt
  })
  const claims = q.dequeueReadyBatch({ file: env.file })
  assert.deepEqual(
    claims.map((c: Ticket) => [c.branch, c.sha]),
    [[sib, old]],
  )
  const results = [{ branch: sib, status: 'CONFLICT_DEFERRED' }]

  // merge-batch.mjs settleThenRebase, step 1: the consumer's own settlement (lock taken and released).
  const settled = q.applyBatchResults(claims, results, { file: env.file, mainSha })
  assert.deepEqual(settled.failed, [sib], 'budget exhausted: settled failed')

  // Step 2: the sibling rebase. Snapshot the queue file the moment publishRebase asks for the lock again — that
  // is exactly what a concurrent reader (DAG waiter / orphan sweep) can read while merge-tree/commit-tree ran.
  let midFlight: Ticket | undefined
  const withQueue = <T>(file: string, mutate: (s: { entries: Ticket[] }) => T): T => {
    midFlight ??= env.ticket(sib)
    return q.withQueue(file, mutate)
  }
  const logs: string[] = []
  rebaseConflictSiblings(claims, results, () => settled, {
    queue: { withQueue, markFailed: q.markFailed },
    repo: env.repo,
    file: env.file,
    mainSha,
    log: (l: string) => logs.push(l),
  })
  assert.ok(midFlight, `the rebase reached publishRebase (${logs.join(' | ')})`)
  assert.equal(midFlight.sha, old)
  assert.equal(
    midFlight.state,
    'failed',
    'observable mid-rebase: settled failed at the claimed head',
  )

  // A DAG waiter polling in that window takes the observed failure as the ticket's final verdict.
  const verdict = await waitOn(sib, old, [midFlight])
  assert.equal(verdict.exit, 1)
  assert.equal(verdict.status, 'CONFLICT_DEFERRED')

  // Contract: the waiter's final verdict and the queue's end state agree.
  const end = env.ticket(sib)
  assert.equal(
    env.git('rev-parse', sib),
    old,
    `branch ref moved after a waiter already reported ${sib}@${old.slice(0, 12)} failed (${logs.join(' | ')})`,
  )
  assert.deepEqual(
    { sha: end.sha, state: end.state },
    { sha: old, state: 'failed' },
    'a failed ticket a waiter observed was resurrected as a queued rebased head',
  )
})

test('rebase decided before settlement: a clean budget-exhausted sibling is never observable failed', t => {
  const env = setupRepo(t)
  const sib = 'agents/sib'
  const old = env.branch(sib, 'sib.txt')
  env.branch('agents/landed', 'landed.txt')
  env.git('merge', '-q', '--no-edit', 'agents/landed')
  const mainSha = env.git('rev-parse', 'main')
  q.enqueueBranch({ branch: sib, sha: old }, { file: env.file })
  q.withQueue(env.file, (s: { entries: Ticket[] }) => {
    const e = s.entries.find(x => x.branch === sib)
    if (e) e.attempts = q.MAX_ATTEMPTS - 1
  })
  const claims = q.dequeueReadyBatch({ file: env.file })
  const results = [{ branch: sib, status: 'CONFLICT_DEFERRED' }]
  const observed: string[] = []
  const withQueue = <T>(file: string, mutate: (s: { entries: Ticket[] }) => T): T => {
    observed.push(env.ticket(sib).state)
    return q.withQueue(file, mutate)
  }
  const settled = rebaseConflictSiblings(
    claims,
    results,
    () => {
      observed.push(env.ticket(sib).state)
      return q.applyBatchResults(claims, results, { file: env.file, mainSha })
    },
    {
      queue: { withQueue, markFailed: q.markFailed },
      repo: env.repo,
      file: env.file,
      mainSha,
      log: () => {},
    },
  )
  const tip = env.git('rev-parse', sib)
  assert.notEqual(tip, old, 'the sibling was rebased onto the new main')
  assert.deepEqual(observed, ['in_flight', 'queued'], 'never failed at any lock boundary')
  assert.deepEqual(
    { sha: env.ticket(sib).sha, state: env.ticket(sib).state },
    { sha: tip, state: 'queued' },
  )
  assert.deepEqual([settled.requeued, settled.failed, settled.stale], [[sib], [], []])
})
