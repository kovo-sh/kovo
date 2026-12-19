/**
 * `kovo-dispatch --target-branch agents/x` DAG completion (scripts/lib/kovo-dispatch-dag.mjs `runDagDispatch` ->
 * merge-train-requeue-moved-head.mts `requeueTargetHead`): a DAG that ends ok over agents/x's failed queue ticket
 * enqueues the head it left at the ticket's recorded priority (on main it stayed failed at the old sha until an
 * operator enqueued it by hand). A red DAG, a promoted target, and a host that is not the train host never enqueue.
 * Real git repo + the real queue; the plan executor is stubbed to "land" the job by moving the target ref.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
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
import {
  defaultTargetRequeueDeps,
  requeueTargetHeadsSafely,
  TARGET_HEAD_REQUEUE_FAILED,
} from '../scripts/lib/kovo-dispatch-dag-requeue.mts'
import { QUEUE_LOCK_BUSY } from '../scripts/lib/merge-train-queue.mjs'
import {
  handOffMovedHead,
  requeueTargetHead,
} from '../scripts/lib/merge-train-requeue-moved-head.mts'

type Fn = (...a: any[]) => any
const lib = (rel: string) => new URL(`../scripts/${rel}`, import.meta.url).href
const { runDagDispatch } = (await import(lib('lib/kovo-dispatch-dag.mjs'))) as Record<string, Fn>
const { enqueueBranch, markFailed, readQueue } = (await import(
  lib('lib/merge-train-queue.mjs')
)) as Record<string, Fn>

const TARGET = 'agents/integration-x'

function fixture(t: TestContext, { trainHost = true } = {}) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-target-requeue-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const state = join(root, 'state')
  mkdirSync(state)
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    HOME: root,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
  }
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const base = git('rev-parse', 'HEAD')
  const commitOn = (parent: string, msg: string) =>
    git('commit-tree', `${parent}^{tree}`, '-p', parent, '-m', msg)
  if (trainHost)
    writeFileSync(
      join(state, 'merge-train-host.json'),
      JSON.stringify({ host: hostname(), ssh: 'localhost', repo }),
    )
  const file = join(state, 'merge-train-queue.json')
  // agents/x failed in the train at `failed`, enqueued in the `high` lane.
  const failed = commitOn(base, 'x work')
  git('update-ref', `refs/heads/${TARGET}`, failed)
  enqueueBranch({ branch: TARGET, sha: failed, priority: 'high' }, { file, env })
  markFailed(TARGET, failed, { file, status: 'GATE_FAILED', reason: 'fixture', mainSha: base })
  const ticket = () => readQueue(file).entries.find((e: { branch: string }) => e.branch === TARGET)
  return { repo, env, git, failed, commitOn, ticket }
}

async function runTargetDag(
  fx: ReturnType<typeof fixture>,
  o: { exit: number; promoteMain?: boolean },
) {
  let landed = ''
  // The job's repair lands on the target branch (merge-stream.sh onto agents/x) and the node ends `exit`.
  const executePlan = async (_p: unknown, opts: any) => {
    landed = fx.commitOn(fx.failed, 'repair landed on the target')
    fx.git('update-ref', `refs/heads/${TARGET}`, landed)
    const row = {
      stream: opts.jobs[0].stream,
      mode: 'implement',
      branch: 'agents/fix-x',
      exit: o.exit,
    }
    return { exitCode: o.exit, rows: [{ ...row, detail: o.exit ? 'merge-failed' : null }] }
  }
  const lines: string[] = []
  const sink = { write: (c: string) => (lines.push(c), true) }
  const job = { stream: 'fix-x', mode: 'implement', model: 'opus' }
  const node = { id: 'fix-x', kind: 'job', dependsOn: [], job }
  const host = {
    planFor: () => ({ repoRoot: fx.repo }),
    executePlan,
    poolOk: () => true,
    env: fx.env,
    stdout: sink,
    stderr: sink,
    signalTarget: {},
  }
  const opts = {
    dag: [node],
    jobs: [job],
    autoMerge: true,
    targetBranch: TARGET,
    promoteMain: o.promoteMain === true,
  }
  const code = await runDagDispatch(opts, host)
  return { code, landed, out: lines.join('') }
}

test('a --target-branch DAG that ends ok enqueues the new head at the ticket priority (fails on main)', async t => {
  const fx = fixture(t)
  const r = await runTargetDag(fx, { exit: 0 })
  assert.equal(r.code, 0, r.out)
  const e = fx.ticket()
  assert.equal(e.sha, r.landed, r.out)
  assert.equal(e.state, 'queued')
  assert.equal(e.priority, 'high')
  assert.equal(e.nonKernel, false, 'admitted to the kernel lane: the queue kernel checks apply')
  const line = `REQUEUE_MOVED_HEAD branch=${TARGET} from=${fx.failed.slice(0, 12)} to=${r.landed.slice(0, 12)}`
  assert.ok(r.out.includes(`${line} by=target-branch`), r.out)
})

test('a red DAG, a --promote-main target, or a non-train host never enqueue the target head', async t => {
  for (const [label, o, trainHost] of [
    ['red', { exit: 1 }, true],
    ['promoted', { exit: 0, promoteMain: true }, true],
    ['off-host', { exit: 0 }, false],
  ] as const) {
    const fx = fixture(t, { trainHost })
    const r = await runTargetDag(fx, o)
    const e = fx.ticket()
    assert.equal(e.state, 'failed', `${label}: ${r.out}`)
    assert.equal(e.sha, fx.failed, label)
    if (label === 'off-host')
      assert.match(
        r.out,
        /TARGET_HEAD_REQUEUE_SKIPPED target=agents\/integration-x reason=off_train_host/,
      )
  }
})

test('a busy queue flock on the target-head enqueue is retried and ledgered, never dropped as a one-shot unqueued (fails on main)', async t => {
  const fx = fixture(t)
  const moved = fx.commitOn(fx.failed, 'repair landed on the target')
  fx.git('update-ref', `refs/heads/${TARGET}`, moved)
  // A frozen flock holder: the queue's `flock -w` reports busy (rc 75) at once instead of after its 15s wait.
  const bin = join(fx.env.HOME, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'flock'), '#!/bin/sh\nexit 75\n', { mode: 0o755 })
  const savedPath = process.env.PATH
  process.env.PATH = `${bin}:${savedPath ?? ''}`
  t.after(() => {
    process.env.PATH = savedPath
  })
  const lines: string[] = []
  const io = { repo: fx.repo, env: fx.env, say: (l: string) => lines.push(l) }
  const ledger = join(fx.env.KOVO_STATE_DIR, 'dispatch-rejections.jsonl')

  // The target-branch hand-off returns the busy enqueue to its caller, unreported (the caller owns the retry).
  const out = requeueTargetHead(TARGET, io)
  assert.ok(out.kind === 'lock_busy', JSON.stringify(out))
  assert.match(out.why, /queue lock .* busy/)
  assert.ok(
    !existsSync(ledger),
    'a retried busy enqueue writes no per-attempt REQUEUE_MOVED_HEAD_FAILED row',
  )

  // Every other caller keeps the sweep's next_sweep (transient), ledgered unqueued head (retried next sweep).
  const sweep = handOffMovedHead({ ...fx.ticket(), stream: 'fix-x' }, moved, {
    ...io,
    file: join(fx.env.KOVO_STATE_DIR, 'merge-train-queue.json'),
    nowMs: Date.now(),
    as: { kind: 'moved_head', by: 'orphan-sweep' },
  })
  assert.notEqual(sweep.kind, 'lock_busy')
  assert.ok(sweep.kind === 'unqueued' && sweep.retry === 'next_sweep', JSON.stringify(sweep))
  rmSync(ledger, { force: true })

  // The production deps retry the returned busy on the poll cadence, then ledger the spent budget.
  lines.length = 0
  // The production requeue on a virtual clock: the real git calls never eat the 30ms budget on a loaded host.
  let clock = 0
  const deps = {
    ...(await defaultTargetRequeueDeps({ lockTimeoutMs: 30, lockPollMs: 10 })),
    now: () => clock,
    sleep: async (ms: number) => {
      clock += ms
    },
  }
  const failed = await requeueTargetHeadsSafely([TARGET], io, deps)
  assert.deepEqual(failed, [TARGET], lines.join('\n'))
  const retries = lines.filter(l => l.includes(`TARGET_HEAD_REQUEUE_LOCK_BUSY target=${TARGET}`))
  assert.equal(retries.length, 3, lines.join('\n'))
  const rows = readFileSync(ledger, 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l))
  assert.deepEqual(
    rows.map(r => [r.reason, r.code]),
    [[TARGET_HEAD_REQUEUE_FAILED, QUEUE_LOCK_BUSY]],
  )
  assert.equal(fx.ticket().state, 'failed')
  assert.equal(fx.ticket().sha, fx.failed)
})
