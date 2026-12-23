/**
 * kovo-dispatch-pressure: the dispatcher's merge-train admission handshake (BACKPRESSURE-2 a). In-process cases drive
 * `withMergeTrainPressure` against a sandboxed state dir (queue file, landing bus, red lock, real ledger) with a
 * recording executor standing in for worker placement; real-process cases spawn scripts/kovo-dispatch.mjs end to end
 * in a hermetic host (temp HOME / KOVO_STATE_DIR, fixture git repo) and never reach a worker.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const MIN = 60_000
type Row = Record<string, any>
type Executor = (
  plan: unknown,
  opts: unknown,
  deps?: unknown,
) => Promise<{ exitCode: number; rows: Row[] }>
const { release } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-train-pressure.mts')).href
)) as { release: (stream: string, env: Record<string, string>) => { kind: string } }
const { withMergeTrainPressure } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-pressure.mts')).href
)) as {
  withMergeTrainPressure: (
    e: Executor,
    ctx: {
      env: Record<string, string>
      say: (l: string) => void
      abortExitCode: number
      replan: (opts: unknown) => unknown
    },
  ) => Executor
}

interface Sandbox {
  readonly env: Record<string, string>
  readonly state: string
  readonly gate: string
  queue(n: number): void
  landing(branch: string, mergedAtMs: number): void
  ledger(): Row[]
}

function sandbox(
  t: TestContext,
  root = mkdtempSync(join(tmpdir(), 'kdp-')),
  env: Record<string, string> = {},
): Sandbox {
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const state = env.KOVO_STATE_DIR ?? join(root, 'state')
  const gate = join(root, 'gate')
  mkdirSync(state, { recursive: true })
  mkdirSync(gate, { recursive: true })
  let sha = 0
  return {
    env: { HOME: root, KOVO_STATE_DIR: state, ...env, KOVO_GATE_STATE_DIR: gate },
    state,
    gate,
    queue(n) {
      const enqueuedAt = new Date(Date.now() - 50 * MIN).toISOString() // waiting 50 min: over 20
      const entries = Array.from({ length: n }, (_, i) => ({
        branch: `agents/q${i}`,
        state: 'queued',
        enqueuedAt,
      }))
      writeFileSync(
        join(state, 'merge-train-queue.json'),
        JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries }),
      )
    },
    landing(branch, mergedAtMs) {
      const event = {
        schemaVersion: 1,
        sha: (++sha).toString(16).padStart(40, '0'),
        branch,
        stream: branch.replace(/^agents\//, ''),
        priority: 'normal',
        changedFiles: ['a.txt'],
        touchesKernel: false,
        mergedAt: new Date(mergedAtMs).toISOString(),
      }
      appendFileSync(join(state, 'main-landings.jsonl'), `${JSON.stringify(event)}\n`)
    },
    ledger() {
      const file = join(state, 'dispatch-backpressure.jsonl')
      if (!existsSync(file)) return []
      return readFileSync(file, 'utf8')
        .trim()
        .split('\n')
        .filter(Boolean)
        .map(l => JSON.parse(l))
    },
  }
}

/** 4 queued tickets waiting 50 min (over the 20 min live queued-wait target): over target. */
function overTarget(s: Sandbox): void {
  s.queue(4)
  s.landing('agents/old', Date.now() - 50 * MIN)
}

const job = (stream: string, extra: Row = {}) => ({
  stream,
  mode: 'implement',
  model: 'opus',
  ...extra,
})

function harness(s: Sandbox, signals = new EventEmitter()) {
  const executed: string[][] = []
  const plans: unknown[] = []
  const lines: string[] = []
  let replans = 0
  const execute: Executor = async (plan, opts) => {
    executed.push((opts as { jobs: { stream: string }[] }).jobs.map(j => j.stream))
    plans.push(plan)
    return { exitCode: 0, rows: [] }
  }
  const run = withMergeTrainPressure(execute, {
    env: s.env,
    say: l => lines.push(l),
    abortExitCode: 130,
    replan: () => ({ jobs: [], baseSha: `post-park-${++replans}` }), // stands in for planFor at the current HEAD
  })
  const dispatch = (jobs: Row[], extra: Row = {}, leases: Record<string, string[]> = {}) =>
    run(
      { jobs: jobs.map(j => ({ stream: j.stream, lease: leases[j.stream] })) },
      { jobs, queuePollMs: 20, queueMaxWaitSec: 60, ...extra },
      {
        signalTarget: signals,
      },
    )
  return { executed, plans, lines, signals, dispatch }
}

async function until(what: string, cond: () => boolean): Promise<void> {
  const deadline = Date.now() + 10_000
  while (!cond()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`)
    await delay(10)
  }
}
const parkedIn = (s: Sandbox, stream: string) => () =>
  s.ledger().some(r => r.kind === 'park' && r.stream === stream)

describe('kovo-dispatch merge-train pressure handshake', { concurrency: true }, () => {
  test('an over-target run parks at $0 (no worker), and one landing admits it', async t => {
    const s = sandbox(t)
    overTarget(s)
    const h = harness(s)
    const pending = h.dispatch([job('a')])
    await until('park', parkedIn(s, 'a'))
    await delay(60) // a few re-polls: still parked, still no worker
    assert.deepEqual(h.executed, [], 'a parked run never reaches worker placement')
    assert.deepEqual(h.lines, [
      '[kovo-dispatch] PRESSURE_PARK stream=a oldest_queued_wait_min=50 position=1',
    ])
    s.landing('agents/x', Date.now() + 1)
    assert.equal((await pending).exitCode, 0)
    assert.deepEqual(h.executed, [['a']])
    assert.deepEqual(
      s.ledger().map(r => [r.kind, r.stream]),
      [
        ['park', 'a'],
        ['release', 'a'],
        ['admit', 'a'],
      ],
    )
    assert.equal(h.lines.at(-1), '[kovo-dispatch] PRESSURE_ADMIT stream=a why=released')
    await h.dispatch([job('a')]) // an escalation tier / timeout resume of the admitted stream never re-parks
    assert.deepEqual(h.executed, [['a'], ['a']])
    assert.equal(s.ledger().length, 3)
  })

  test('a parked run re-cuts its plan after admission; an unparked run keeps its own plan', async t => {
    const s = sandbox(t)
    overTarget(s)
    const h = harness(s)
    const pending = h.dispatch([job('rp')])
    await until('park', parkedIn(s, 'rp'))
    s.landing('agents/x', Date.now() + 1)
    assert.equal((await pending).exitCode, 0)
    assert.deepEqual(
      h.plans,
      [{ jobs: [], baseSha: 'post-park-1' }],
      'the worker branches from the post-park tip',
    )
    const calm = harness(sandbox(t))
    await calm.dispatch([job('np')])
    assert.deepEqual(
      calm.plans,
      [{ jobs: [{ stream: 'np', lease: undefined }] }],
      'no park: no re-plan',
    )
  })

  test('a SIGINT during an in-flight admit that answers admit aborts (no worker, no release banked)', async t => {
    const s = sandbox(t) // under target: the very first admit answers `admit`
    const signals = new EventEmitter()
    signals.on('newListener', (name: string) => {
      if (name === 'SIGINT') queueMicrotask(() => signals.emit('SIGINT')) // lands while admit is in flight
    })
    const h = harness(s, signals)
    const res = await h.dispatch([job('late')])
    assert.deepEqual([res.exitCode, res.rows[0]!.detail], [130, 'pressure-park-aborted'])
    assert.deepEqual(h.executed, [], 'an aborted handshake never spawns a worker')
    assert.deepEqual(
      s.ledger().map(r => [r.kind, r.stream]),
      [['admit', 'late']],
    )
    assert.equal(
      h.lines.at(-1),
      '[kovo-dispatch] PRESSURE_PARK_END stream=late reason=aborted park=admission_unspent',
    )
    assert.equal(signals.listenerCount('SIGINT'), 0, 'handshake listeners are removed')
  })

  test('an operator release admits the parked run once and never bypasses a later dispatch', async t => {
    const s = sandbox(t)
    overTarget(s)
    const h = harness(s)
    const pending = h.dispatch([job('op')])
    await until('park', parkedIn(s, 'op'))
    assert.equal(release('op', s.env).kind, 'released')
    assert.equal((await pending).exitCode, 0)
    assert.equal(h.lines.at(-1), '[kovo-dispatch] PRESSURE_ADMIT stream=op why=released')
    assert.equal(release('op', s.env).kind, 'not_parked', 'a release is never banked')
    const next = harness(s) // a fresh dispatch (not a re-execution inside the admitted run)
    const later = await next.dispatch([job('op')], { queueMaxWaitSec: 0 })
    assert.deepEqual([later.exitCode, later.rows[0]!.detail], [75, 'pressure-park-timeout'])
    assert.deepEqual([h.executed, next.executed], [[['op']], []])
  })

  test('exempt classes never park while over target; a plain implement run does (negative control)', async t => {
    const s = sandbox(t)
    overTarget(s)
    const h = harness(s)
    await h.dispatch([job('research', { mode: 'research' })])
    await h.dispatch([job('review', { mode: 'review' })])
    await h.dispatch([job('ops', { mode: 'ops' })])
    await h.dispatch([job('operator')], { criticalReason: 'merge-infra' })
    await h.dispatch(
      [job('tooling')],
      {},
      { tooling: ['scripts/merge-batch.mjs', 'tests/merge-batch.test.ts'] },
    )
    assert.deepEqual(h.executed, [['research'], ['review'], ['ops'], ['operator'], ['tooling']])
    const plain = h.dispatch([job('plain')], {}, { plain: ['scripts/other.mts'] })
    await until('plain park', parkedIn(s, 'plain'))
    writeFileSync(join(s.gate, 'main-red.lock'), 'sha=abc\n')
    await h.dispatch([job('red')])
    h.signals.emit('SIGINT')
    assert.equal((await plain).exitCode, 130)
    assert.deepEqual(
      h.executed.map(([x]) => x),
      ['research', 'review', 'ops', 'operator', 'tooling', 'red'],
    )
    assert.deepEqual(
      s
        .ledger()
        .filter(r => r.kind === 'admit')
        .map(r => [r.stream, r.why.kind, r.why.reason]),
      [
        ['research', 'exempt', 'read_only_mode'],
        ['review', 'exempt', 'read_only_mode'],
        ['ops', 'exempt', 'read_only_mode'],
        ['operator', 'exempt', 'operator_critical'],
        ['tooling', 'exempt', 'train_tooling'],
        ['red', 'exempt', 'main_red'],
      ],
    )
  })

  test('NEVER-AGAIN a: conflict repairs, post-merge P0 fixes and flaky fixes are admitted far over target', async t => {
    const s = sandbox(t)
    s.queue(20) // 20 queued tickets waiting 50 min: over target
    s.landing('agents/old', Date.now() - 50 * MIN)
    const h = harness(s)
    await h.dispatch([job('cutover-node')], { targetBranch: 'agents/c25-int' }) // a --target-branch run / DAG node
    await h.dispatch([job('remerge-mt-scoped-gate')])
    await h.dispatch([job('fix-forward', { closesPostReviews: ['r305-abc'] })])
    await h.dispatch([job('fix-p0-kernel-r305-abc-p0-1', { mergePriority: 'critical' })])
    await h.dispatch([job('fix-flaky-merge-batch', { mergePriority: 'high' })])
    const repairs = ['cutover-node', 'remerge-mt-scoped-gate', 'fix-forward']
    repairs.push('fix-p0-kernel-r305-abc-p0-1', 'fix-flaky-merge-batch')
    assert.deepEqual(
      h.executed.map(([x]) => x),
      repairs,
    )
    const feat = h.dispatch([job('feat-foo')], { targetBranch: null }) // negative control: a feature run
    await until('feat park', parkedIn(s, 'feat-foo'))
    assert.equal(h.executed.length, 5, 'a feature run reached worker placement over target')
    h.signals.emit('SIGINT')
    assert.equal((await feat).exitCode, 130)
    assert.deepEqual(
      s
        .ledger()
        .filter(r => r.kind === 'admit')
        .map(r => [r.stream, r.why.reason]),
      [
        ['cutover-node', 'conflict_repair'],
        ['remerge-mt-scoped-gate', 'conflict_repair'],
        ['fix-forward', 'post_merge_p0'],
        ['fix-p0-kernel-r305-abc-p0-1', 'post_merge_p0'],
        ['fix-flaky-merge-batch', 'flaky_fix'],
      ],
    )
  })

  test('TD-FASTTRACK b: a critical run without a reason defaults to p0 and is admitted far over target', async t => {
    const s = sandbox(t)
    overTarget(s)
    const h = harness(s)
    await h.dispatch([job('p0-fix', { mergePriority: 'critical' })])
    await h.dispatch([job('p0-fleet', { priority: 'critical' })])
    await h.dispatch([job('p0-infra', { priority: 'critical', criticalReason: 'merge-infra' })])
    assert.deepEqual(h.executed, [['p0-fix'], ['p0-fleet'], ['p0-infra']])
    assert.deepEqual(
      s.ledger().map(r => [r.kind, r.stream, r.why.reason]),
      [
        ['admit', 'p0-fix', 'operator_critical'],
        ['admit', 'p0-fleet', 'operator_critical'],
        ['admit', 'p0-infra', 'operator_critical'],
      ],
    )
    assert.deepEqual(h.lines, [
      '[kovo-dispatch] PRESSURE_ADMIT stream=p0-fix why=operator_critical',
      '[kovo-dispatch] PRESSURE_ADMIT stream=p0-fleet why=operator_critical',
      '[kovo-dispatch] PRESSURE_ADMIT stream=p0-infra why=operator_critical',
    ])
  })

  test('cancel and timeout abandon the park without a release; unreadable pressure state fails open', async t => {
    const s = sandbox(t)
    overTarget(s)
    const h = harness(s)
    const cancelled = h.dispatch([job('c')])
    await until('park', parkedIn(s, 'c'))
    h.signals.emit('SIGINT')
    const res = await cancelled
    assert.deepEqual(
      [res.exitCode, res.rows[0]!.stream, res.rows[0]!.exit, res.rows[0]!.detail],
      [130, 'c', 130, 'pressure-park-aborted'],
    )
    const timedOut = await h.dispatch([job('w')], { queueMaxWaitSec: 0 })
    const fresh = harness(s)
    assert.deepEqual([timedOut.exitCode, timedOut.rows[0]!.detail], [75, 'pressure-park-timeout'])
    assert.deepEqual(h.executed, [])
    assert.deepEqual(
      s
        .ledger()
        .filter(r => r.kind !== 'park')
        .map(r => [r.kind, r.stream, r.reason]),
      [
        ['drop', 'c', 'abandoned'],
        ['drop', 'w', 'abandoned'],
      ],
    )
    assert.ok(
      h.lines.includes('[kovo-dispatch] PRESSURE_PARK_END stream=c reason=aborted park=abandoned'),
    )
    // Regression (infra-54949cce56): the abandoned stream's next dispatch still parks while over target.
    const again = await fresh.dispatch([job('c')], { queueMaxWaitSec: 0 })
    assert.deepEqual([again.exitCode, again.rows[0]!.detail], [75, 'pressure-park-timeout'])
    assert.deepEqual([h.executed, fresh.executed], [[], []])
    assert.equal(h.signals.listenerCount('SIGINT'), 0, 'park listeners are removed')

    writeFileSync(join(s.state, 'merge-train-queue.json'), '{not json')
    await h.dispatch([job('corrupt')])
    assert.deepEqual(h.executed, [['corrupt']])
    assert.match(
      h.lines.at(-1)!,
      /^\[kovo-dispatch\] PRESSURE_FAIL_OPEN stream=corrupt error=".*JSON/,
    )
  })

  test('a dry run never admits, parks, or writes the ledger', async t => {
    const s = sandbox(t)
    overTarget(s)
    const h = harness(s)
    await h.dispatch([job('dry')], { dryRun: true })
    assert.deepEqual(h.executed, [['dry']])
    assert.deepEqual(s.ledger(), [])
    assert.deepEqual(h.lines, [])
  })
})

/** Fixture repo + brief, and a hermetic host env whose KOVO_STATE_DIR is the pressure sandbox. */
function realHost(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kdp-real-')))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  makeFixtureRepo('empty-main', { repo })
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Map the module graph and report the seams.\n')
  const env = hermeticHostEnv(join(root, 'host'), { CI: '' })
  const s = sandbox(t, root, env)
  overTarget(s)
  const args = (...extra: string[]) => [
    DISPATCH,
    '--stream',
    'feat-p',
    '--prompt-file',
    join(root, 'brief.md'),
    '--pool',
    'local',
    ...extra,
  ]
  return { root, repo, s, args }
}

describe('kovo-dispatch.mjs real process', { concurrency: true }, () => {
  test('--dry-run never parks nor touches the backpressure ledger', async t => {
    const { repo, s, args } = realHost(t)
    const run = (...extra: string[]) =>
      spawnAsync(t, process.execPath, args(...extra), { cwd: repo, env: s.env, signal: t.signal })
    const [r, bad] = await Promise.all([
      run('--dry-run', '--json', '--critical-reason', 'merge-infra'),
      run('--dry-run', '--critical-reason', 'because'),
    ])
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).jobs[0].stream, 'feat-p')
    assert.doesNotMatch(r.stderr, /PRESSURE_/)
    assert.equal(bad.status, 2)
    assert.match(
      bad.stderr,
      /--critical-reason: merge-train critical reason must be one of merge-infra\|main-red\|p0/,
    )
    assert.deepEqual(s.ledger(), [])
  })

  test('an over-target run parks before any worker, times out (exit 75) and abandons its park', async t => {
    const { root, repo, s, args } = realHost(t)
    const r = await spawnAsync(t, process.execPath, args('--queue-max-wait-sec', '0'), {
      cwd: repo,
      env: s.env,
      signal: t.signal,
    })
    assert.equal(r.status, 75, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stdout, /feat-p \| implement \| opus-56 \| - \| 75 \| pressure-park-timeout/) // non-kernel default
    assert.deepEqual(
      s.ledger().map(x => [x.kind, x.stream]),
      [
        ['park', 'feat-p'],
        ['drop', 'feat-p'],
      ],
    )
    assert.ok(!existsSync(join(root, 'worktrees', 'feat-p')), 'no worker worktree while parked')
  })

  test('SIGINT on a parked run exits 130 and abandons the park (no release)', async t => {
    const { repo, s, args } = realHost(t)
    const exited = spawnAsync(t, process.execPath, args('--queue-poll-ms', '50'), {
      cwd: repo,
      env: s.env,
      signal: t.signal,
    })
    await until('real park', parkedIn(s, 'feat-p'))
    const park = s.ledger().find(x => x.kind === 'park')!
    process.kill(park.ownerPid, 'SIGINT') // the park's owner is the dispatcher process itself
    const r = await exited
    assert.equal(r.status, 130, r.stderr)
    assert.notEqual(r.signal, 'SIGINT', 'the parked dispatcher handles SIGINT and exits cleanly')
    assert.deepEqual(
      s.ledger().map(x => [x.kind, x.stream, x.reason ?? null]),
      [
        ['park', 'feat-p', null],
        ['drop', 'feat-p', 'abandoned'],
      ],
    )
  })
})
