/**
 * Landed work is never stranded in the local base ref, and a green DAG stays green:
 *
 *   1. merge-queue-daemon.mjs `--once --push --cleanup-worktrees`: a failed `git push origin <base>` keeps every merged
 *      worktree + branch (cleanup was gated only on local `<base>` containment); a pushed pass still cleans up.
 *   2. kovo-dispatch-dag.mjs post-green `requeueTargetHeads` (kovo-dispatch-dag-requeue.mts): a busy queue flock is
 *      retried within the lock-wait budget, and a queue schema throw is ledgered for `--status` while the DAG exits 0.
 *
 * Hermetic: temp git repos + temp state dir, a stub merge command, real daemon processes, the real queue.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { enqueueBranch, markFailed, QUEUE_LOCK_BUSY } from '../scripts/lib/merge-train-queue.mjs'
import {
  requeueTargetHeadsSafely,
  TARGET_HEAD_REQUEUE_FAILED,
  type TargetRequeueDeps,
} from '../scripts/lib/kovo-dispatch-dag-requeue.mts'

type Fn = (...a: any[]) => any
const lib = (rel: string) => new URL(`../scripts/${rel}`, import.meta.url).href
const DAEMON = fileURLToPath(lib('merge-queue-daemon.mjs'))
const { runDagDispatch } = (await import(lib('lib/kovo-dispatch-dag.mjs'))) as Record<string, Fn>

const BRANCH = 'agents/cleanup-push'

function root(t: TestContext, prefix: string) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    HOME: dir,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_OFF: '1',
  }
  return { dir, state, env }
}

function daemonFixture(t: TestContext, remote: 'ok' | 'unreachable') {
  const { dir, env } = root(t, 'kovo-cleanup-push-')
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, ...a], { env, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const origin = join(dir, 'origin.git')
  if (remote === 'ok') execFileSync('git', ['init', '-q', '--bare', '-b', 'main', origin], { env })
  git('remote', 'add', 'origin', remote === 'ok' ? origin : join(dir, 'missing.git'))
  if (remote === 'ok') git('push', '-q', 'origin', 'main')
  const wt = join(dir, 'wt')
  git('worktree', 'add', '-q', '-b', BRANCH, wt, 'main')
  writeFileSync(join(wt, 'work.ts'), 'export const x = 1\n')
  execFileSync('git', ['-C', wt, 'add', '-A'], { env })
  execFileSync('git', ['-C', wt, 'commit', '-q', '-m', 'work'], { env })
  // Stub merge-stream: lands the branch on local main, then reports it merged.
  const stub = join(dir, 'stub-merge.sh')
  writeFileSync(
    stub,
    [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      `git -C ${JSON.stringify(repo)} merge -q --no-edit ${BRANCH} >/dev/null`,
      `echo "TRAIN_MERGED=${BRANCH} TRAIN_FAILED= TRAIN_CONFLICT= TRAIN_SKIP_KERNEL="`,
      'echo "merge-stream: TRAIN_MERGED"',
      '',
    ].join('\n'),
  )
  const pass = spawnSync(
    process.execPath,
    [
      DAEMON,
      '--once',
      '--json',
      '--push',
      '--cleanup-worktrees',
      '--remote-gate',
      'local',
      '--merge-cmd',
      `bash ${stub}`,
    ],
    { cwd: repo, env, encoding: 'utf8', timeout: 20_000 },
  )
  const branchExists =
    spawnSync('git', ['-C', repo, 'rev-parse', '--verify', '--quiet', `refs/heads/${BRANCH}`], {
      env,
    }).status === 0
  return { pass, wt, branchExists, out: `${pass.stdout}\n${pass.stderr}` }
}

test('a failed push keeps the merged worktree and branch (fails on main)', t => {
  const f = daemonFixture(t, 'unreachable')
  assert.notEqual(f.pass.status, 0, f.out)
  assert.ok(existsSync(f.wt), `worktree kept: ${f.out}`)
  assert.ok(f.branchExists, `branch kept: ${f.out}`)
  assert.match(f.out, /cleanup skipped agents\/cleanup-push: push origin main failed/)
})

test('a pushed pass checks the remote base and cleans the merged worktree + branch', t => {
  const f = daemonFixture(t, 'ok')
  assert.equal(f.pass.status, 0, f.out)
  assert.ok(!existsSync(f.wt), `worktree removed: ${f.out}`)
  assert.ok(!f.branchExists, `branch removed: ${f.out}`)
})

function fakeDeps(requeue: TargetRequeueDeps['requeue'], budgetMs: number) {
  let clock = 0
  const sleeps: number[] = []
  const deps: TargetRequeueDeps = {
    requeue,
    lockBusyCode: QUEUE_LOCK_BUSY,
    lockTimeoutMs: budgetMs,
    lockPollMs: 10,
    now: () => clock,
    sleep: async ms => {
      sleeps.push(ms)
      clock += ms
    },
  }
  return { deps, sleeps }
}

const busy = () => Object.assign(new Error('queue lock busy'), { code: QUEUE_LOCK_BUSY })
const enqueued = { kind: 'enqueued', head: 'a'.repeat(40) } as const

test('requeue retries QUEUE_LOCK_BUSY within the lock-wait budget, then succeeds', async t => {
  const { state, env } = root(t, 'kovo-requeue-busy-')
  let calls = 0
  const { deps, sleeps } = fakeDeps(() => {
    calls += 1
    if (calls < 3) throw busy()
    return enqueued
  }, 1000)
  const lines: string[] = []
  const failed = await requeueTargetHeadsSafely(
    ['agents/a'],
    { repo: state, env, say: l => lines.push(l) },
    deps,
  )
  assert.deepEqual(failed, [])
  assert.equal(calls, 3)
  assert.deepEqual(sleeps, [10, 10])
  assert.equal(
    lines.filter(l => l.includes('TARGET_HEAD_REQUEUE_LOCK_BUSY target=agents/a')).length,
    2,
  )
  assert.ok(
    !existsSync(join(state, 'dispatch-rejections.jsonl')),
    'a recovered requeue ledgers nothing',
  )
})

test('a spent lock budget is ledgered and the next target still runs', async t => {
  const { state, env } = root(t, 'kovo-requeue-spent-')
  const seen: string[] = []
  const { deps } = fakeDeps(ref => {
    seen.push(ref)
    if (ref === 'agents/a') throw busy()
    return enqueued
  }, 25)
  const failed = await requeueTargetHeadsSafely(
    ['agents/a', 'agents/b'],
    { repo: state, env, say: () => {} },
    deps,
  )
  assert.deepEqual(failed, ['agents/a'])
  assert.ok(seen.includes('agents/b'))
  const rec = JSON.parse(readFileSync(join(state, 'dispatch-rejections.jsonl'), 'utf8').trim())
  assert.equal(rec.reason, TARGET_HEAD_REQUEUE_FAILED)
  assert.equal(rec.code, QUEUE_LOCK_BUSY)
})

test('a returned lock_busy hand-off (the enqueue flock) is retried, then ledgered once the budget is spent (fails on main)', async t => {
  const { state, env } = root(t, 'kovo-requeue-returned-busy-')
  let calls = 0
  const lockBusy = {
    kind: 'lock_busy',
    why: 'merge-train queue lock q.json.lock busy for 15s',
  } as const
  const recovered = fakeDeps(() => (++calls < 3 ? lockBusy : enqueued), 1000)
  const lines: string[] = []
  const io = { repo: state, env, say: (l: string) => lines.push(l) }
  assert.deepEqual(await requeueTargetHeadsSafely(['agents/a'], io, recovered.deps), [])
  assert.equal(calls, 3)
  assert.deepEqual(recovered.sleeps, [10, 10])
  assert.equal(
    lines.filter(l => l.includes('TARGET_HEAD_REQUEUE_LOCK_BUSY target=agents/a')).length,
    2,
  )
  assert.ok(
    !existsSync(join(state, 'dispatch-rejections.jsonl')),
    'a recovered requeue ledgers nothing',
  )

  const spent = fakeDeps(() => lockBusy, 25)
  assert.deepEqual(await requeueTargetHeadsSafely(['agents/a'], io, spent.deps), ['agents/a'])
  const rec = JSON.parse(readFileSync(join(state, 'dispatch-rejections.jsonl'), 'utf8').trim())
  assert.equal(rec.reason, TARGET_HEAD_REQUEUE_FAILED)
  assert.equal(rec.code, QUEUE_LOCK_BUSY)
  assert.match(rec.error, /queue lock .* busy/)
})

test('an unqueued hand-off (already ledgered by the hand-off) fails the target without a second row', async t => {
  const { state, env } = root(t, 'kovo-requeue-unqueued-')
  const { deps, sleeps } = fakeDeps(
    () => ({ kind: 'unqueued', why: 'branch_rewritten', retry: 'next_push' }),
    1000,
  )
  const io = { repo: state, env, say: () => {} }
  assert.deepEqual(await requeueTargetHeadsSafely(['agents/a'], io, deps), ['agents/a'])
  assert.deepEqual(sleeps, [])
  assert.ok(!existsSync(join(state, 'dispatch-rejections.jsonl')))
})

test('a queue schema throw after a green DAG is ledgered for --status and the DAG exits 0 (fails on main)', async t => {
  const { dir, state, env } = root(t, 'kovo-requeue-schema-')
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, ...a], { env, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const base = git('rev-parse', 'HEAD')
  const target = 'agents/integration-y'
  const failedSha = git('commit-tree', `${base}^{tree}`, '-p', base, '-m', 'y work')
  git('update-ref', `refs/heads/${target}`, failedSha)
  writeFileSync(
    join(state, 'merge-train-host.json'),
    JSON.stringify({ host: hostname(), ssh: 'localhost', repo }),
  )
  const file = join(state, 'merge-train-queue.json')
  enqueueBranch({ branch: target, sha: failedSha }, { file, env })
  markFailed(target, failedSha, { file, status: 'GATE_FAILED', reason: 'fixture', mainSha: base })
  writeFileSync(file, JSON.stringify({ schema: 'kovo.merge-train-queue/v0', entries: [] }))
  const lines: string[] = []
  const sink = { write: (c: string) => (lines.push(c), true) }
  const job = { stream: 'fix-y', mode: 'implement', model: 'opus' }
  const row = { stream: 'fix-y', mode: 'implement', branch: 'agents/fix-y', exit: 0, detail: null }
  const code = await runDagDispatch(
    {
      dag: [{ id: 'fix-y', kind: 'job', dependsOn: [], job }],
      jobs: [job],
      autoMerge: true,
      targetBranch: target,
    },
    {
      planFor: () => ({ repoRoot: repo }),
      executePlan: async () => ({ exitCode: 0, rows: [row] }),
      poolOk: () => true,
      env,
      stdout: sink,
      stderr: sink,
      signalTarget: {},
    },
  )
  const out = lines.join('')
  assert.equal(code, 0, out)
  assert.match(
    out,
    /TARGET_HEAD_REQUEUE_FAILED target=agents\/integration-y error=.*unexpected schema/,
  )
  const rec = JSON.parse(readFileSync(join(state, 'dispatch-rejections.jsonl'), 'utf8').trim())
  assert.equal(rec.reason, TARGET_HEAD_REQUEUE_FAILED)
  assert.equal(rec.target, target)
  rmSync(file) // the operator repairs the queue; the ledgered row outlives it
  const status = spawnSync(process.execPath, [DAEMON, '--status'], {
    cwd: repo,
    env,
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.match(
    `${status.stdout}\n${status.stderr}`,
    /SILENT dispatch_rejections\(24h\): 1 — agents\/integration-y:target_head_requeue_failed@/,
  )
})
