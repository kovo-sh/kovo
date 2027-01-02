/**
 * Run-level `--promote-main`: a job that settles `handoff_override` exits 0 but never lands on the integration branch,
 * so the branch must not be promoted to main without it. A promotion that does run never blocks the dispatcher, and an
 * abort stops it. The real dispatcher over real git (DAG and single job) with a real `merge-stream.sh` child; only the
 * LLM worker and that script's body are scripted.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { GATE_OVERRIDE_REL, GATE_OVERRIDE_SCHEMA } from '../scripts/lib/gate-override.mts'
import { HANG_LOG_IDLE_MS, hangCeilingMs } from '../scripts/lib/lease-hang-policy.mts'
import { runBatch } from '../scripts/run-batch.mjs'
import { promoteTargetToMain } from '../scripts/lib/kovo-dispatch-target-landing.mts'
import { fixture, run, whenLine, writes, type Fixture } from './helpers/dag-early-start-fixture.ts'

const TARGET = 'agents/integration'
const PROMOTE = ['--target-branch', TARGET, '--promote-main']
type Work = ReturnType<typeof writes>

const lands = (name: string): Work => writes({ [`docs/${name}.md`]: `${name}\n` }, name)
/** The worker commits, then leaves a valid override receipt (gitignored in a real checkout, so untracked). */
const overrides =
  (name: string): Work =>
  (wt, f) => {
    void lands(name)(wt, f)
    const path = join(wt, GATE_OVERRIDE_REL)
    mkdirSync(dirname(path), { recursive: true })
    const receipt = {
      schema: GATE_OVERRIDE_SCHEMA,
      rule_id: 'brief',
      reason: 'wrong_premise',
      evidence: 'fixture proof',
      created_at: '2026-01-01T00:00:00Z',
    }
    writeFileSync(path, JSON.stringify(receipt))
  }

/** A real `scripts/merge-stream.sh` child: logs its arguments, runs `body`, then reports the landing. */
function mergeScript(f: Fixture, body = '') {
  const calls = join(f.root, 'merge-calls')
  const script = `echo "$*" >> '${calls}'\n${body}\necho "merge-stream: MERGED $1"\n`
  f.put(f.repo, { '.gitignore': '/.kovo/\n', 'scripts/merge-stream.sh': script }, 'merge script')
  return () => (existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n') : [])
}

async function promoteRun(launch: 'dag' | 'single', work: Record<string, Work>) {
  const f = fixture()
  const merges = mergeScript(f)
  const jobs = Object.keys(work).map(stream => ({ stream }))
  const r = await run(f, { jobs, work, launch, argv: PROMOTE })
  const onTarget = f.git(f.repo, 'ls-tree', '-r', '--name-only', TARGET, '--', 'docs').split('\n')
  return { ...r, merges: merges(), onTarget }
}

test('--dag: one handoff_override job withholds the promotion of the landed rest', async () => {
  const r = await promoteRun('dag', { green: lands('green'), held: overrides('held') })
  assert.match(r.log, /HANDOFF_OVERRIDE job=held/)
  assert.match(r.log, /DAG_TARGET_REQUEUE_WITHHELD unlanded=held/)
  assert.ok(r.onTarget.includes('docs/green.md'), r.log)
  assert.ok(!r.onTarget.includes('docs/held.md'), r.log)
  assert.match(
    r.log,
    /PROMOTE_MAIN_SKIPPED target=agents\/integration reason=unlanded-jobs unlanded=held$/m,
  )
  assert.deepEqual(r.merges, [], 'merge-stream.sh never runs')
  assert.equal(r.code, 1, r.log)
})

test('single job: a handoff_override row withholds the promotion', async () => {
  const r = await promoteRun('single', { held: overrides('held') })
  assert.match(r.log, /HANDOFF_OVERRIDE job=held/)
  assert.match(r.log, /PROMOTE_MAIN_SKIPPED .*reason=unlanded-jobs unlanded=held$/m)
  assert.deepEqual(r.merges, [], 'merge-stream.sh never runs')
  assert.equal(r.code, 1, r.log)
})

for (const launch of ['dag', 'single'] as const) {
  test(`${launch} clean twin: a fully landed run is promoted once`, async () => {
    const r = await promoteRun(launch, { green: lands('green') })
    assert.ok(r.onTarget.includes('docs/green.md'), r.log)
    assert.doesNotMatch(r.log, /PROMOTE_MAIN_SKIPPED/)
    assert.match(r.log, /PROMOTE_MAIN_DONE target=agents\/integration exit=0/)
    assert.equal(r.merges.length, 1)
    assert.match(r.merges[0]!, /^agents\/integration --remote-gate /)
    assert.equal(r.code, 0, r.log)
  })
}

test('promoteTargetToMain: a red run keeps its own reason and exit code, unlanded or not', async () => {
  const f = fixture()
  const lines: string[] = []
  const merges = mergeScript(f)
  const io = {
    repoRoot: f.repo,
    env: f.env,
    deps: {},
    abort: { aborted: false, children: new Set<ChildProcess>() },
    say: (l: string) => void lines.push(l),
  }
  const opts = { promoteMain: true, targetBranch: TARGET }
  for (const unlanded of [[], ['held']])
    assert.equal(await promoteTargetToMain(opts, 42, { ...io, unlanded }), 42)
  assert.equal(lines.length, 2)
  for (const l of lines) assert.match(l, /PROMOTE_MAIN_SKIPPED .*reason=not-all-jobs-green exit=42/)
  assert.equal(await promoteTargetToMain(opts, 0, { ...io, unlanded: ['a', 'b'] }), 1)
  assert.match(lines.at(-1)!, /reason=unlanded-jobs unlanded=a,b$/)
  assert.deepEqual(merges(), [], 'merge-stream.sh never runs')
})

/** How far the sibling worker is from its hang ceiling when it starts. */
const CEILING_LEFT_MS = 3000
const OWN = { stream: 'own', targetBranch: TARGET, promoteMain: true }

test('--dag: a sibling worker that exits 0 during a node promotion is not timed out at its hang ceiling', async () => {
  const f = fixture()
  const [merging, exited] = [join(f.root, 'merging'), join(f.root, 'exited')]
  const await_ = (path: string) => `while [ ! -e '${path}' ]; do sleep 0.02; done`
  // The merge outlives the sibling's ceiling; the sibling exits first, while the merge runs.
  mergeScript(f, `: > '${merging}'\n${await_(exited)}\nsleep ${CEILING_LEFT_MS / 1000 + 0.3}`)
  const landed = whenLine(/INT_MERGE_DONE job=own .*exit=0/)
  let sibling: { readonly exit: number | null; readonly tail?: string } | undefined
  const sib: Work = async (wt, fx) => {
    await landed.seen
    // The real runBatch on the dispatcher's event loop. The job is CEILING_LEFT_MS short of its real hang ceiling, and
    // its log has been silent for longer than the idle limit.
    const silentSince = new Date(Date.now() - HANG_LOG_IDLE_MS - 60_000).toISOString()
    const cmd = `${await_(merging)}; touch -d ${silentSince} /proc/self/fd/1; : > '${exited}'; exit 0`
    const startedAt = Date.now() - hangCeilingMs('coding-worker')! + CEILING_LEFT_MS
    const worker = { name: 'sib', cmd, startedAt }
    const sink = { write: () => true }
    const batch = await runBatch(
      {
        jobs: [worker],
        jobKind: 'coding-worker',
        maxParallel: 1,
        logDir: f.root,
        failFast: false,
        keepRunning: false,
        onJobDone: undefined,
        jobTimeoutSec: undefined, // the kind's hang ceiling applies
        pool: 'off',
      },
      { env: f.env, stdout: sink, stderr: sink, signalTarget: new EventEmitter() },
    )
    sibling = batch.jobs[0]
    await lands('sib')(wt, fx)
  }
  const jobs = [OWN, { stream: 'sib' }]
  const r = await run(f, { jobs, work: { own: lands('own'), sib }, onLine: landed.onLine })
  assert.match(r.log, /PROMOTE_MAIN_DONE target=agents\/integration exit=0/)
  assert.equal(sibling?.exit, 0, `the worker exited 0, run-batch reported: ${sibling?.tail}`)
  assert.equal(r.code, 0, r.log)
})

/** Reports itself as running, then hangs with a background child that only a group kill reaches. */
const hang = (f: Fixture) => `sleep 30 & echo $! > '${f.root}/pid.tmp'
mv '${f.root}/pid.tmp' '${f.root}/pid'; wait`
/** Sends SIGTERM to the run once the merge child runs; resolves with the background child's pid. */
async function abortOnceMerging(f: Fixture, signalTarget: EventEmitter): Promise<number> {
  const pid = join(f.root, 'pid')
  while (!existsSync(pid)) await new Promise(r => setTimeout(r, 10))
  signalTarget.emit('SIGTERM')
  return Number(readFileSync(pid, 'utf8'))
}
const isAlive = (pid: number): boolean => {
  try {
    return !/^\d+ \(.*\) Z/.test(readFileSync(`/proc/${pid}/stat`, 'utf8')) // a zombie is dead too
  } catch {
    return false
  }
}

for (const scope of ['node', 'dag', 'single'] as const) {
  test(`SIGTERM during a ${scope} promotion kills the merge and its children`, async () => {
    const f = fixture()
    mergeScript(f, hang(f))
    const signalTarget = new EventEmitter()
    const job = scope === 'node' ? OWN : { stream: 'own' }
    const launch = scope === 'single' ? 'single' : 'dag'
    const argv = scope === 'node' ? [] : PROMOTE
    const running = run(f, { jobs: [job], work: { own: lands('own') }, launch, argv, signalTarget })
    const [r, pid] = await Promise.all([running, abortOnceMerging(f, signalTarget)])
    assert.match(r.log, /PROMOTE_MAIN_DONE target=agents\/integration exit=143/)
    assert.equal(r.code, 130, r.log)
    for (let i = 0; i < 100 && isAlive(pid); i++) await new Promise(w => setTimeout(w, 10))
    assert.equal(isAlive(pid), false, 'the background child outlived the abort')
    assert.equal(signalTarget.listenerCount('SIGTERM'), 0)
  })
}

test('promoteTargetToMain: an aborted run never starts the merge', async () => {
  const f = fixture()
  const merges = mergeScript(f)
  f.git(f.repo, 'branch', TARGET)
  const lines: string[] = []
  const exit = await promoteTargetToMain({ promoteMain: true, targetBranch: TARGET }, 0, {
    repoRoot: f.repo,
    env: f.env,
    deps: {},
    say: l => void lines.push(l),
    unlanded: [],
    abort: { aborted: true, children: new Set<ChildProcess>() },
  })
  assert.equal(exit, 130)
  assert.match(lines.at(-1)!, /PROMOTE_MAIN_SKIPPED .*reason=aborted$/)
  assert.deepEqual(merges(), [])
})
