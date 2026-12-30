/**
 * An operator drop holds against every job that started before it (merge-train-operator-drop.mts). 2026-12-30: a branch
 * was dropped while the automatic repair of its conflict ran; the repair queued its new head and that head landed. An
 * enqueue by hand and a job started after the drop still queue the branch. Hermetic: temp repo + temp queue file.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createDagMergeTrain } from '../scripts/lib/merge-train-dag-train.mts'
import { mergeJobEnv } from '../scripts/lib/merge-train-operator-drop.mts'
import { applySupersede } from '../scripts/lib/merge-train-operator.mts'
import {
  dropBranch,
  enqueueBranch,
  queuePath,
  readQueue,
  withQueue,
} from '../scripts/lib/merge-train-queue-store.mts'
import { repairBindingEnv } from '../scripts/lib/merge-train-repair-binding.mts'
import { markFailed, markLanded } from '../scripts/lib/merge-train-settlement.mts'
import { type Fixture, fixture, row, run, writes } from './helpers/dag-early-start-fixture.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const CLI = fileURLToPath(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url))
const STREAM = 'note'
const BRANCH = `agents/${STREAM}`
const OPTS = {
  stream: STREAM,
  preflightVerified: false,
  drum: null,
  landing: { push: 'no-push', remoteGate: 'auto', syncWarmFarm: false },
} as const
const REASON = 'replaced by the reviewed branch'
/** Lets the clock pass the last recorded stamp, so "after" is a later millisecond. */
const tick = () => new Promise(r => setTimeout(r, 5))
const iso = () => new Date().toISOString()

const trainHost = (f: Fixture) => {
  seedThisHostTrainRecord(f.env.KOVO_STATE_DIR!)
  return queuePath(f.env)
}
/** The queue's own train; every ticket it queues is settled by `settle` before the job waits on it. */
const trainOf = (f: Fixture, settle: (sha: string) => void, say = (_: string) => {}, env = f.env) =>
  createDagMergeTrain({
    repo: f.repo,
    env,
    say: l => {
      say(l)
      if (l.includes('MERGE_ENQUEUED')) settle(f.git(f.repo, 'rev-parse', BRANCH))
    },
    lockTimeoutMs: 5000,
    lockPollMs: 10,
  })

/** BRANCH with a first head that failed in the queue and a newer head nobody queued. */
function failedBranch() {
  const f = fixture()
  const file = trainHost(f)
  f.git(f.repo, 'checkout', '-q', '-b', BRANCH)
  const first = f.put(f.repo, { 'docs/note.md': 'first\n' }, 'docs: note')
  const repaired = f.put(f.repo, { 'docs/note.md': 'repaired\n' }, 'docs: repair')
  f.git(f.repo, 'checkout', '-q', 'main')
  const fail = (sha: string) =>
    markFailed(BRANCH, sha, {
      file,
      status: 'CONFLICT_DEFERRED',
      reason: 'conflict',
      mainSha: f.base,
    })
  const land = (sha: string) => void markLanded(BRANCH, sha, { file, landedSha: sha })
  enqueueBranch({ branch: BRANCH, sha: first }, { file })
  fail(first)
  const ticket = () => readQueue(file).entries.find(e => e.branch === BRANCH)
  const state = () => [ticket()?.state, ticket()?.sha]
  return { f, file, first, repaired, fail, land, state }
}

test('the dispatcher: a branch dropped while its conflict repair runs is not queued again', async () => {
  const f = fixture()
  const file = trainHost(f)
  let queued = 0
  const settle = (sha: string) => {
    queued += 1
    if (queued > 1) return void markLanded(BRANCH, sha, { file, landedSha: sha }) // the fault: it lands
    f.put(f.repo, { 'docs/shared.md': 'one\nMAIN\nthree\n' }, 'docs: main edits the same line')
    markFailed(BRANCH, sha, {
      file,
      status: 'CONFLICT_DEFERRED',
      reason: 'conflict',
      mainSha: f.base,
    })
  }
  const r = await run(f, {
    launch: 'single',
    jobs: [{ stream: STREAM }],
    argv: ['--auto-repair', '2'],
    work: {
      [STREAM]: [
        writes({ 'docs/shared.md': 'one\nBRANCH\nthree\n' }, 'docs: branch edit'),
        wt => {
          assert.equal(dropBranch(BRANCH, REASON, file), 1)
          f.git(wt, 'reset', '-q', '--hard', 'main')
          f.put(wt, { 'docs/shared.md': 'one\nBOTH\nthree\n' }, 'docs: resolved')
        },
      ],
    },
    mergeTrain: say => trainOf(f, settle, say),
  })
  assert.match(r.log, /AUTO_REPAIR job=note attempt=1\/2 reason=conflict/)
  assert.equal(queued, 1, r.log)
  assert.equal(readQueue(file).entries[0]!.state, 'superseded')
  assert.match(r.log, new RegExp(`DROPPED ${BRANCH} .*by an operator at .*${REASON}`))
  assert.match(row(r, STREAM), /dropped/)
  assert.doesNotMatch(r.log, /AUTO_REPAIR job=note attempt=2/)
  assert.notEqual(r.code, 0, 'the branch did not land')
})

test('every enqueue of a job from before the drop is refused: first, remerge and flake re-arm', async () => {
  for (const how of ['enqueue', 'remerge', 'flakeRetry'] as const) {
    const b = failedBranch()
    const train = trainOf(b.f, b.land)
    train.jobStarted(BRANCH)
    dropBranch(BRANCH, REASON, b.file)
    await tick()
    train.jobStarted(BRANCH) // the plan of a repair: still the same job
    const r = how === 'enqueue' ? await train.enqueue(BRANCH, OPTS) : await train[how](BRANCH, null)
    assert.deepEqual([r.status, r.exit], ['DROPPED', 1], how)
    assert.match(r.line, /by an operator at .*replaced by the reviewed branch/)
    assert.deepEqual(b.state(), ['superseded', b.first], how)
  }
})

test('a drop holds when the branch has no ticket yet', async () => {
  const b = failedBranch()
  withQueue(b.file, q => void (q.entries = []))
  const train = trainOf(b.f, b.land)
  assert.equal(dropBranch(BRANCH, REASON, b.file), 0)
  assert.equal((await train.enqueue(BRANCH, OPTS)).status, 'DROPPED')
  assert.deepEqual(readQueue(b.file).entries, [])
})

const enqueueCli = (b: ReturnType<typeof failedBranch>, env: Record<string, string | undefined>) =>
  spawnSync(
    process.execPath,
    [CLI, 'enqueue', '--branch', BRANCH, '--skip-check', '--repo', b.f.repo],
    { cwd: b.f.repo, env, encoding: 'utf8', timeout: 30_000 },
  )

test('an enqueue by hand after the drop queues the branch, and the old job does not replace its head', async () => {
  const b = failedBranch()
  const old = trainOf(b.f, b.land)
  dropBranch(BRANCH, REASON, b.file)
  // By hand: a full code head (no fast lane), so the ticket stays queued.
  b.f.git(b.f.repo, 'checkout', '-q', BRANCH)
  const byHand = b.f.put(b.f.repo, { 'scripts/tool.sh': 'echo hand\n' }, 'feat: by hand')
  const r = enqueueCli(b, b.f.env)
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(b.state(), ['queued', byHand])
  b.f.put(b.f.repo, { 'docs/note.md': 'late repair\n' }, 'docs: late repair')
  assert.equal((await old.remerge(BRANCH, null)).status, 'DROPPED')
  assert.deepEqual(b.state(), ['queued', byHand])
})

test('a child process that enqueues for a job from before the drop is refused', () => {
  const b = failedBranch()
  const env = mergeJobEnv(b.f.env, BRANCH) // this process started before the drop
  dropBranch(BRANCH, REASON, b.file)
  const r = enqueueCli(b, env)
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stdout + r.stderr, /by an operator/)
  assert.deepEqual(b.state(), ['superseded', b.first])
  // The start names its branch: it says nothing about another one.
  assert.equal(enqueueCli(b, mergeJobEnv(b.f.env, 'agents/other')).status, 0)
  assert.deepEqual(b.state(), ['queued', b.repaired])
})

test('a job started after the drop queues the branch, in a new dispatcher or a running one', async () => {
  for (const where of ['new dispatcher', 'running dispatcher']) {
    const b = failedBranch()
    const running = trainOf(b.f, b.land)
    dropBranch(BRANCH, REASON, b.file)
    await tick()
    const train = where === 'new dispatcher' ? trainOf(b.f, b.land) : running
    train.jobStarted(BRANCH)
    assert.equal((await train.enqueue(BRANCH, OPTS)).status, 'MERGED', where)
    assert.deepEqual(b.state(), ['landed', b.repaired], where)
  }
})

test('an orphan repair: refused when dispatched before the drop, queued when dispatched after it', async () => {
  const b = failedBranch()
  const before = { branch: BRANCH, dispatchedAt: iso() }
  await tick()
  dropBranch(BRANCH, REASON, b.file)
  await tick()
  const late = trainOf(b.f, b.land, undefined, repairBindingEnv(b.f.env, before) as typeof b.f.env)
  late.jobStarted(BRANCH)
  assert.equal((await late.enqueue(BRANCH, OPTS)).status, 'DROPPED')
  // The sweep's own hand-off of the repaired head, also once somebody queued the branch by hand again.
  const handOff = (dispatchedAt: string, sha: string) =>
    enqueueBranch(
      { branch: BRANCH, sha, repairBinding: { branch: BRANCH, dispatchedAt } },
      { file: b.file },
    )
  assert.equal(handOff(before.dispatchedAt, b.repaired).enqueued, false)
  const byHand = 'a'.repeat(40)
  assert.equal(enqueueBranch({ branch: BRANCH, sha: byHand }, { file: b.file }).enqueued, true)
  assert.match(handOff(before.dispatchedAt, b.repaired).refused ?? '', /by an operator/)
  assert.deepEqual(b.state(), ['queued', byHand])
  b.fail(byHand)
  assert.equal(handOff(iso(), b.repaired).enqueued, true)
})

test('a ticket superseded without an operator drop is queued again by a running job, as before', async () => {
  const b = failedBranch()
  const train = trainOf(b.f, b.land)
  await tick()
  const sibling = { branch: `${BRANCH}-r2`, sha: 'b'.repeat(40), state: 'landed' }
  assert.equal(
    withQueue(b.file, q => applySupersede(q, { branch: BRANCH, sha: b.first }, sibling, iso())),
    true,
  )
  assert.deepEqual(b.state(), ['superseded', b.first])
  assert.equal((await train.enqueue(BRANCH, OPTS)).status, 'MERGED')
  assert.equal(readQueue(b.file).drops, undefined)
})

test('the drop command names the live dispatcher of the branch and leaves it running', async t => {
  const b = failedBranch()
  const dir = join(b.f.root, 'fake')
  mkdirSync(dir)
  const script = join(dir, 'kovo-dispatch.mjs')
  const up = join(dir, 'up.pid')
  // A dispatcher whose worker child names the stream, as a repair in progress does.
  writeFileSync(
    script,
    `import { spawn } from 'node:child_process'
import { renameSync, writeFileSync } from 'node:fs'
const hold = 'console.log("up"); setInterval(() => {}, 1000)'
const c = spawn(process.execPath, ['-e', hold, '--', '--stream', '${STREAM}'])
c.stdout.once('data', () => {
  writeFileSync('${up}.tmp', String(process.pid))
  renameSync('${up}.tmp', '${up}')
})
`,
  )
  const ended = spawnAsync(t, process.execPath, [script, '--stream', STREAM], {
    cwd: dir,
    env: b.f.env,
    signal: t.signal,
  })
  while (!existsSync(up)) await tick()
  const pid = Number(readFileSync(up, 'utf8'))
  const drop = (branch: string) =>
    spawnSync(process.execPath, [CLI, 'drop', '--branch', branch, '--reason', REASON], {
      env: b.f.env,
      encoding: 'utf8',
      timeout: 30_000,
    })
  const r = drop(BRANCH)
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, new RegExp(`DROPPED ${BRANCH} tickets=1`))
  assert.deepEqual(r.stderr.match(/DROP_LIVE_JOB .*? pid=\d+ state=\w+/g), [
    `DROP_LIVE_JOB branch=${BRANCH} pid=${pid} state=working`,
  ])
  const none = drop('agents/other')
  assert.equal(none.status, 1)
  assert.doesNotMatch(none.stderr, /DROP_LIVE_JOB/)
  process.kill(pid, 0) // still running: throws once it is gone
  process.kill(pid, 'SIGTERM')
  assert.equal((await ended).signal, 'SIGTERM')
})
