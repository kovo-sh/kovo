/**
 * pmr-812cbfc5f8b4: the standing consumer's post-landing recheck (merge-train-standing-consumer.mts
 * `createPostLandingRecheck`) spawns the REAL `merge-train-queued-recheck.mts` child end to end, over a real git repo
 * and a temp queue (no pool, no network: a conflicting ticket settles at the `git merge-tree` step, before any batch).
 *   - a landing cycle runs the child, which settles the conflicting queued ticket `failed` / CONFLICT_DEFERRED; the
 *     daemon (`runQueuedDaemon`) stopped by SIGTERM right after a landing cycle returns WITHOUT waiting on the
 *     recheck: the unref'd child is still in flight at `daemon stopped`, then finishes on its own and still settles
 *     its ticket (it is never left held);
 *   - negative paths only log a typed `QUEUED_RECHECK_FAILED` line and never throw: a child that never starts
 *     (missing cwd -> spawn_error) and a child that exits non-zero (unknown <base>).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { type CycleOpts, runQueuedDaemon } from '../scripts/lib/merge-queue-consumer.mts'
import { enqueueBranch, queuePath, readQueue } from '../scripts/lib/merge-train-queue-store.mts'
import { createPostLandingRecheck } from '../scripts/lib/merge-train-standing-consumer.mts'

type Entry = { branch: string; state: string; status?: string }

/** Collects log lines; `until(pred)` resolves once a line matches (an interval handle keeps the loop alive, since
 *  the recheck child is unref'd and holds nothing of its own). */
function lineLog() {
  const lines: string[] = []
  const waiters: { pred: (l: string) => boolean; done: (l: string) => void }[] = []
  const log = (m: string) => {
    lines.push(m)
    for (const w of [...waiters])
      if (w.pred(m)) {
        waiters.splice(waiters.indexOf(w), 1)
        w.done(m)
      }
  }
  const until = (pred: (l: string) => boolean) =>
    new Promise<string>(resolve => {
      const hit = lines.find(pred)
      if (hit !== undefined) return resolve(hit)
      const keep = setInterval(() => {}, 20)
      waiters.push({
        pred,
        done: l => {
          clearInterval(keep)
          resolve(l)
        },
      })
    })
  return { lines, log, until }
}

/** A real repo whose `agents/app-a` ticket conflicts with `main` in a.txt, enqueued in a temp state dir. */
function fixture(t: { after: (fn: () => void) => void }) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-standing-recheck-'))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const keys = ['KOVO_STATE_DIR', 'KOVO_GATE_STATE_DIR', 'KOVO_TMPDIR', 'KOVO_POOL_LEASES_PATH']
  const saved = Object.fromEntries(keys.map(k => [k, process.env[k]]))
  process.env.KOVO_STATE_DIR = state
  process.env.KOVO_GATE_STATE_DIR = state
  process.env.KOVO_TMPDIR = join(root, 'tmp')
  process.env.KOVO_POOL_LEASES_PATH = join(root, 'pool-leases.json')
  t.after(() => {
    for (const [k, v] of Object.entries(saved))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    rmSync(root, { recursive: true, force: true })
  })
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^GIT_/.test(k))),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (content: string, msg: string) => {
    writeFileSync(join(repo, 'a.txt'), `${content}\n`)
    git('add', 'a.txt')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('base', 'base')
  git('checkout', '-q', '-b', 'agents/app-a')
  const sha = commit('branch side', 'branch')
  git('checkout', '-q', 'main')
  commit('main side', 'main moved')
  const file = queuePath()
  enqueueBranch({ branch: 'agents/app-a', sha, nonKernel: true }, { file })
  const ticket = () =>
    (readQueue(file).entries as readonly Entry[]).find(e => e.branch === 'agents/app-a')!
  return { root, repo, state, file, ticket }
}

const isSummary = (l: string) => l.startsWith('queued-recheck: ')

test('SIGTERM after a landing cycle stops the daemon without waiting on the in-flight recheck', async t => {
  const f = fixture(t)
  const { lines, log, until } = lineLog()
  const before = new Set(process.listeners('SIGTERM'))
  let cycles = 0
  const runCycle = async (_o: CycleOpts) => {
    cycles++
    const daemonHandler = process.listeners('SIGTERM').find(l => !before.has(l))
    assert.ok(daemonHandler, 'the daemon installed its SIGTERM handler')
    ;(daemonHandler as (sig: NodeJS.Signals) => void)('SIGTERM')
    return {
      code: 0,
      dequeued: 0,
      merged: [],
      results: [],
      gateCalls: 1,
      landings: 1,
      queue: { dequeued: 0, settled: { failed: [] } },
    }
  }
  const code = await runQueuedDaemon(
    {
      repo: f.repo,
      base: 'main',
      remoteGate: 'local',
      push: false,
      json: false,
      interval: 0.05,
      coalesceMs: 0,
    },
    {
      lockPath: join(f.state, 'merge-queue.lock'),
      redLock: join(f.state, 'main-red.lock'),
      standingFile: join(f.state, 'standing.json'),
      log,
      codeFreshness: { check: () => ({ stale: false }) },
      settleOwedReopen: () => true,
      onRedLock: async () => false,
      onRedFixForward: async () => ({ kind: 'none', reason: 'no_lock' }) as const,
      runCycle: runCycle as never,
    },
  )
  assert.equal(code, 0, lines.join('\n'))
  assert.equal(cycles, 1, lines.join('\n'))
  assert.equal(lines.at(-1), 'daemon stopped', lines.join('\n'))
  // The recheck was still running when the daemon returned: no summary yet, ticket still queued.
  assert.ok(!lines.some(isSummary), `the daemon waited on the recheck:\n${lines.join('\n')}`)
  assert.equal(f.ticket().state, 'queued')
  // The orphaned child finishes on its own and still settles its ticket (never left held).
  await until(isSummary)
  const out = lines.join('\n')
  assert.ok(!lines.some(l => l.startsWith('QUEUED_RECHECK_FAILED')), out)
  assert.ok(lines.indexOf('daemon stopped') < lines.findIndex(isSummary), out)
  assert.ok(
    lines.some(l => /settled=CONFLICT_DEFERRED/.test(l)),
    out,
  )
  assert.equal(f.ticket().state, 'failed', out)
})

test('a recheck child that never starts logs QUEUED_RECHECK_FAILED and never throws', async t => {
  const f = fixture(t)
  const { lines, log, until } = lineLog()
  const missing = join(f.root, 'no-such-checkout')
  const recheck = createPostLandingRecheck({ repo: missing, base: 'main', file: f.file, log })
  recheck.afterCycle({ landings: 0 })
  assert.deepEqual(lines, [], 'a cycle that landed nothing starts no recheck')
  recheck.afterCycle({ landings: 1 })
  const line = await until(l => l.startsWith('QUEUED_RECHECK_FAILED'))
  assert.match(line, /^QUEUED_RECHECK_FAILED fault=\S+ .*\(queued tickets left for the gate\)$/)
  assert.equal(f.ticket().state, 'queued', lines.join('\n'))
})

test('a recheck child that exits non-zero logs QUEUED_RECHECK_FAILED and leaves tickets queued', async t => {
  const f = fixture(t)
  const { lines, log, until } = lineLog()
  const recheck = createPostLandingRecheck({
    repo: f.repo,
    base: 'no-such-base',
    file: f.file,
    log,
  })
  recheck.afterCycle({ landings: 1 })
  const line = await until(l => l.startsWith('QUEUED_RECHECK_FAILED'))
  const out = lines.join('\n')
  assert.match(
    line,
    /^QUEUED_RECHECK_FAILED fault=\S+ .*\(queued tickets left for the gate\)$/,
    out,
  )
  assert.ok(
    lines.some(l => l.startsWith('merge-train-queued-recheck: ')),
    out,
  )
  assert.equal(f.ticket().state, 'queued', out)
})
