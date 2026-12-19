/**
 * merge-train-pressure: real-process tests of the dispatch admission CLI against a sandboxed state dir (queue file,
 * landing bus, pool leases, DAG run descriptors, red lock, ledger). Every case spawns the actual script end to end.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  replay,
  type LedgerRow,
  type ParkRow,
} from '../scripts/lib/merge-train-pressure-ledger.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts/lib/merge-train-pressure.mts')
const MIN = 60_000

interface Sandbox {
  readonly root: string
  readonly state: string
  readonly gate: string
  run(
    ...args: string[]
  ): Promise<{ status: number | null; json: Record<string, any>; stderr: string }>
  queue(entries: readonly { branch: string; state: string; stream?: string }[]): void
  landing(branch: string, mergedAtMs: number, sha?: string): void
  /** A live pool lease owned by `pid` (default kind `pre-enqueue-check`). */
  lease(pid: number, extra?: Record<string, unknown>): void
  ledger(): Record<string, any>[]
}

function sandbox(t: TestContext): Sandbox {
  const root = mkdtempSync(join(tmpdir(), 'mtp-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const state = join(root, 'state')
  const gate = join(root, 'gate')
  mkdirSync(state, { recursive: true })
  mkdirSync(gate, { recursive: true })
  const env = {
    PATH: process.env.PATH,
    HOME: root,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: gate,
    KOVO_POOL_LEASES_PATH: join(state, 'pool-leases.json'),
  }
  let shaSeq = 0
  const leases: Record<string, unknown>[] = []
  return {
    root,
    state,
    gate,
    async run(...args) {
      const r = await spawnAsync(t, process.execPath, [CLI, ...args, '--json'], {
        cwd: REPO_ROOT,
        env,
        signal: t.signal,
      })
      return {
        status: r.status,
        json: r.stdout.trim() ? JSON.parse(r.stdout) : {},
        stderr: r.stderr,
      }
    },
    queue(entries) {
      writeFileSync(
        join(state, 'merge-train-queue.json'),
        JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries }),
      )
    },
    landing(branch, mergedAtMs, sha = `${(++shaSeq).toString(16).padStart(40, '0')}`) {
      const event = {
        schemaVersion: 1,
        sha,
        branch,
        stream: branch.replace(/^agents\//, ''),
        priority: 'normal',
        changedFiles: ['a.txt'],
        touchesKernel: false,
        mergedAt: new Date(mergedAtMs).toISOString(),
      }
      appendFileSync(join(state, 'main-landings.jsonl'), `${JSON.stringify(event)}\n`)
    },
    lease(pid, extra = {}) {
      const now = Date.now()
      leases.push({
        id: `l${leases.length}`,
        pid,
        caller: null,
        node: 'n1',
        jobKind: 'pre-enqueue-check',
        cores: 1,
        ramGb: 1,
        containers: 0,
        startedAt: now,
        renewedAt: now,
        ttlMs: 20 * MIN,
        expiresAt: now + 20 * MIN,
        ...extra,
      })
      const ledger = { version: 2, lastPlacedAt: {}, gateDemand: null, leases }
      writeFileSync(env.KOVO_POOL_LEASES_PATH, JSON.stringify(ledger))
    },
    ledger() {
      return readFileSync(join(state, 'dispatch-backpressure.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l))
    },
  }
}

const queued = (n: number) =>
  Array.from({ length: n }, (_, i) => ({ branch: `agents/q${i}`, state: 'queued' }))
const admit = async (s: Sandbox, stream: string, priority = 'normal', ...extra: string[]) =>
  s.run('admit', '--stream', stream, '--priority', priority, '--mode', 'implement', ...extra)
const node = (stream: string, status: string, mode: string | null) => ({
  id: stream,
  stream,
  status,
  lease: null,
  mode,
  dependsOn: [],
})
/** A live open DAG run descriptor `<state>/dag-runs/<runId>/meta.json` (default owner: this process). */
function dagRun(
  s: Sandbox,
  runId: string,
  nodes: readonly ReturnType<typeof node>[],
  pid = process.pid,
): void {
  const run = join(s.state, 'dag-runs', runId)
  mkdirSync(run, { recursive: true })
  const meta = {
    version: 1,
    runId,
    pid,
    startTs: Date.now(),
    repo: REPO_ROOT,
    ownerRoom: null,
    baseRef: 'main',
    waveTitle: 'w',
    appendDeadlineTs: null,
    closed: false,
    closedTs: null,
    nodes,
  }
  writeFileSync(join(run, 'meta.json'), JSON.stringify(meta))
}
/** A live foreign dispatcher pid (an idle disposable child, torn down after the test): not this CLI's owner (`process.ppid`). */
function foreignPid(t: TestContext): number {
  const { child } = spawnDisposable(t, process.execPath, ['-e', 'setInterval(() => {}, 1e6)'], {
    stdio: 'ignore',
  })
  return child.pid!
}

/** 4 queued tickets, one landing 50 min ago: 4 / 1 * 60 = 240 min predicted, far over the 15 min target. */
function overTarget(s: Sandbox): void {
  s.queue(queued(4))
  s.landing('agents/old', Date.now() - 50 * MIN)
}

describe('merge-train-pressure CLI', { concurrency: true }, () => {
  test('under target admits every run', async t => {
    const s = sandbox(t)
    s.queue(queued(2))
    for (let i = 0; i < 10; i++) s.landing(`agents/l${i}`, Date.now() - (i + 1) * MIN)
    const r = await admit(s, 'a')
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(r.json, {
      kind: 'admit',
      stream: 'a',
      why: { kind: 'under_target', predictedWaitMin: 12, targetMin: 15 },
    })
    assert.deepEqual(
      s.ledger().map(row => [row.kind, row.stream, row.why.kind]),
      [['admit', 'a', 'under_target']],
    )
  })

  test('over target parks; a re-poll keeps the park without a second row', async t => {
    const s = sandbox(t)
    overTarget(s)
    const first = await admit(s, 'a')
    assert.equal(first.json.kind, 'park', JSON.stringify(first.json))
    assert.equal(first.json.predictedWaitMin, 240)
    assert.equal(first.json.position, 1)
    assert.deepEqual(first.json.workAhead, {
      queued: 4,
      inFlight: 0,
      preEnqueue: 0,
      total: 4,
    })
    assert.equal((await admit(s, 'a')).json.kind, 'park')
    assert.deepEqual(
      s.ledger().map(r => r.kind),
      ['park'],
    )
  })

  test('zero landings in the hour with work ahead is over target; no work ahead is under', async t => {
    const s = sandbox(t)
    s.queue([{ branch: 'agents/q', state: 'in_flight' }])
    const stalled = await admit(s, 'a')
    assert.equal(stalled.json.kind, 'park')
    assert.equal(stalled.json.predictedWaitMin, null)
    s.queue([{ branch: 'agents/q', state: 'landed' }])
    assert.deepEqual((await admit(s, 'b')).json.why, {
      kind: 'under_target',
      predictedWaitMin: 0,
      targetMin: 15,
    })
  })

  test('each landing releases exactly one parked run: priority first, then oldest', async t => {
    const s = sandbox(t)
    overTarget(s)
    for (const [stream, prio] of [
      ['n-old', 'normal'],
      ['h', 'high'],
      ['n-new', 'normal'],
    ])
      assert.equal((await admit(s, stream, prio)).json.kind, 'park')
    assert.equal((await admit(s, 'n-new')).json.position, 3)
    s.landing('agents/x', Date.now())
    assert.equal((await admit(s, 'n-old')).json.kind, 'park') // the one landing went to `h`
    const h = await admit(s, 'h')
    assert.equal(h.json.kind, 'admit')
    assert.equal(h.json.why.kind, 'released')
    assert.equal(h.json.why.cause.branch, 'agents/x')
    s.landing('agents/y', Date.now())
    const st = await s.run('status')
    assert.deepEqual(
      st.json.parked.map((p: { stream: string }) => p.stream),
      ['n-new'],
    )
    assert.equal(st.json.lastRelease.stream, 'n-old')
    assert.deepEqual((await admit(s, 'n-old')).json.why.cause.branch, 'agents/y')
    assert.equal((await admit(s, 'n-new')).json.kind, 'park')
  })

  test('no banking: landings before a park, or with nobody parked, never release it later', async t => {
    const s = sandbox(t)
    s.queue(queued(40))
    for (let i = 0; i < 3; i++) s.landing(`agents/early${i}`, Date.now() - (i + 1) * MIN) // 800 min predicted
    assert.equal((await admit(s, 'a')).json.kind, 'park')
    assert.equal((await admit(s, 'a')).json.kind, 'park')
    assert.equal((await s.run('status')).json.parkedCount, 1)
    assert.ok(
      !s.ledger().some(r => r.kind === 'release'),
      'an earlier landing was banked into a release',
    )
    assert.deepEqual(
      s.ledger().map(r => r.kind),
      ['park'],
    )
  })

  test('exempt classes admit while over target', async t => {
    const s = sandbox(t)
    overTarget(s)
    const cases: [string, string[], string][] = [
      ['research', ['--mode', 'research'], 'read_only_mode'],
      ['review', ['--mode', 'review'], 'read_only_mode'],
      [
        'operator',
        ['--mode', 'implement', '--critical-reason', 'merge-infra'],
        'operator_critical',
      ],
      [
        'tooling',
        ['--mode', 'implement', '--lease', 'scripts/merge-batch.mjs,tests/merge-batch.test.ts'],
        'train_tooling',
      ],
    ]
    for (const [stream, args, reason] of cases) {
      const r = await s.run('admit', '--stream', stream, '--priority', 'high', ...args)
      assert.deepEqual(r.json, { kind: 'admit', stream, why: { kind: 'exempt', reason } }, stream)
    }
    assert.equal(
      (await admit(s, 'plain', 'high', '--lease', 'scripts/other.mts')).json.kind,
      'park',
    )
    writeFileSync(join(s.gate, 'main-red.lock'), 'sha=abc\n')
    assert.deepEqual((await admit(s, 'red')).json.why, { kind: 'exempt', reason: 'main_red' })
  })

  test('NEVER-AGAIN a: queue-unblocking repairs admit far over target; a feature run still parks', async t => {
    const s = sandbox(t)
    s.queue(queued(20))
    s.landing('agents/old', Date.now() - 50 * MIN) // 20 / 1 * 60 = 1200 min predicted
    const cases: [string, string[], string][] = [
      ['remerge-mt-scoped-gate', [], 'conflict_repair'],
      ['cutover-node', ['--repair-class', 'conflict-repair'], 'conflict_repair'],
      ['fix-p0-kernel-r305-abc-p0-1', [], 'post_merge_p0'],
      ['r305-close-abc', [], 'post_merge_p0'],
      ['closer', ['--repair-class', 'post-merge-p0'], 'post_merge_p0'],
      ['fix-flaky-merge-batch', [], 'flaky_fix'],
    ]
    for (const [stream, args, reason] of cases) {
      const r = await admit(s, stream, 'critical', ...args)
      assert.deepEqual(r.json, { kind: 'admit', stream, why: { kind: 'exempt', reason } }, stream)
    }
    const feat = await admit(s, 'feat-foo') // negative control: no repair class
    assert.equal(feat.json.kind, 'park', JSON.stringify(feat.json))
    assert.equal(feat.json.predictedWaitMin, 1200)
    const bad = await admit(s, 'x', 'normal', '--repair-class', 'hotfix')
    assert.equal(bad.status, 2)
    assert.match(
      bad.stderr,
      /--repair-class must be one of conflict-repair\|post-merge-p0\|flaky-fix/,
    )
  })

  test('a critical-lane run that is no repair (no operator reason) parks and is released first', async t => {
    const s = sandbox(t)
    overTarget(s)
    assert.equal((await admit(s, 'older-normal')).json.kind, 'park')
    const p0 = await admit(s, 'p0-fix', 'critical')
    assert.notEqual(p0.json.kind, 'admit') // not exempt: no operator reason, no repair class
    assert.equal(p0.json.position, 1)
    s.landing('agents/z', Date.now())
    assert.equal((await admit(s, 'p0-fix', 'critical')).json.why.kind, 'released')
    assert.equal((await admit(s, 'older-normal')).json.kind, 'park')
  })

  test('an unreadable queue fails open with a ledger row', async t => {
    const s = sandbox(t)
    writeFileSync(join(s.state, 'merge-train-queue.json'), '{not json')
    const r = await admit(s, 'a')
    assert.equal(r.status, 0)
    assert.notEqual(r.json.kind, 'park')
    assert.equal(r.json.kind, 'admit')
    assert.equal(r.json.why.kind, 'fail_open')
    const [row] = s.ledger()
    assert.equal(row.kind, 'admit')
    assert.equal(row.why.kind, 'fail_open')
    assert.match(row.why.error, /JSON/)
    assert.match((await s.run('status')).json.inputError, /JSON/)
  })

  test('a park whose dispatcher is gone is dropped and never takes a release', async t => {
    const s = sandbox(t)
    overTarget(s)
    const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
      encoding: 'utf8',
    })
    const ghost = {
      v: 1,
      at: new Date(Date.now() - 5 * MIN).toISOString(),
      kind: 'park',
      stream: 'ghost',
      priority: 'critical',
      mode: 'implement',
      ownerPid: Number(dead.stdout),
      predictedWaitMin: 240,
      position: 1,
      workAhead: { queued: 4, inFlight: 0, preEnqueue: 0, total: 4 },
      landingsLastHour: 1,
    }
    writeFileSync(join(s.state, 'dispatch-backpressure.jsonl'), `${JSON.stringify(ghost)}\n`)
    assert.equal((await admit(s, 'live')).json.position, 1)
    s.landing('agents/w', Date.now())
    assert.equal((await admit(s, 'live')).json.why.kind, 'released')
    assert.deepEqual(
      s.ledger().map(r => [r.kind, r.stream]),
      [
        ['park', 'ghost'],
        ['drop', 'ghost'],
        ['park', 'live'],
        ['release', 'live'],
        ['admit', 'live'],
      ],
    )
    assert.ok(
      !s.ledger().some(r => r.kind === 'release' && r.stream === 'ghost'),
      'a dead park took a release',
    )
  })

  test('PRESSURE-PREDICTOR a: started coding runs are not work ahead; live pre-enqueue-check runs are', async t => {
    const s = sandbox(t)
    s.queue([{ branch: 'agents/s2', stream: 's2', state: 'queued' }])
    const coding = Array.from({ length: 10 }, (_, i) => node(`c${i}`, 'active', 'implement'))
    dagRun(s, 'run1', coding, foreignPid(t)) // 10 started coding runs, none checking yet
    const st = await s.run('status')
    assert.equal(st.status, 0, st.stderr)
    assert.deepEqual(st.json.workAhead, { queued: 1, inFlight: 0, preEnqueue: 0, total: 1 })
    const checker = foreignPid(t)
    s.lease(checker)
    s.lease(checker)
    s.lease(checker, { caller: 'kovo-dispatch:cooldown' }) // a finished job's cooldown: not a check
    s.lease(checker, { jobKind: 'merge-gate' })
    s.lease(checker, { expiresAt: Date.now() - 1 }) // expired: pruned
    const two = await s.run('status')
    assert.deepEqual(two.json.workAhead, { queued: 1, inFlight: 0, preEnqueue: 2, total: 3 })
    assert.equal(two.json.prediction, 'stalled')
  })

  test('concurrent admits contend on the ledger lock without losing a park', async t => {
    const s = sandbox(t)
    overTarget(s)
    const streams = ['c1', 'c2', 'c3', 'c4', 'c5', 'c6']
    const parks = await Promise.all(streams.map(stream => admit(s, stream)))
    assert.deepEqual(
      parks.map(p => p.json.kind),
      streams.map(() => 'park'),
    )
    const rows = s.ledger()
    assert.deepEqual(rows.map(r => r.stream).sort(), streams)
    assert.deepEqual(
      rows.map(r => r.position),
      [1, 2, 3, 4, 5, 6],
    )
  })

  test('a torn trailing ledger row is skipped and reported, heals on the next append, and never fails open', async t => {
    const s = sandbox(t)
    overTarget(s)
    assert.equal((await admit(s, 'a')).json.kind, 'park')
    const ledgerFile = join(s.state, 'dispatch-backpressure.jsonl')
    appendFileSync(ledgerFile, '{"v":1,"at":"2026-01-01T00:00:00.000Z","kind":"pa') // torn: no newline

    const st = await s.run('status')
    assert.equal(st.status, 0, st.stderr)
    assert.deepEqual(st.json.malformedLedgerLines, [2])
    assert.deepEqual(
      st.json.parked.map((x: { stream: string }) => x.stream),
      ['a'],
    )

    const b = await admit(s, 'b')
    assert.equal(b.status, 0, b.stderr)
    assert.equal(b.json.kind, 'park') // backpressure still on: not fail_open
    assert.match(b.stderr, /DISPATCH_BACKPRESSURE_LEDGER_MALFORMED .* lines=2\n/)
    assert.doesNotMatch(b.stderr, /FAIL_OPEN/)

    const r = await s.run('release', '--stream', 'a')
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.json.kind, 'released')

    const lines = readFileSync(ledgerFile, 'utf8').split('\n')
    assert.equal(lines.at(-1), '') // newline-terminated again
    assert.throws(() => JSON.parse(lines[1]!)) // only the torn row stays malformed
    assert.deepEqual(
      lines.slice(2, -1).map(l => [JSON.parse(l).kind, JSON.parse(l).stream]),
      [
        ['park', 'b'],
        ['release', 'a'],
      ],
    )
    assert.deepEqual((await s.run('status')).json.malformedLedgerLines, [2])
  })

  test('operator release frees a parked run once; usage errors exit 2', async t => {
    const s = sandbox(t)
    overTarget(s)
    assert.equal((await admit(s, 'a')).json.kind, 'park')
    assert.deepEqual((await s.run('release', '--stream', 'a')).json, {
      kind: 'released',
      stream: 'a',
    })
    assert.deepEqual((await admit(s, 'a')).json.why, {
      kind: 'released',
      cause: { kind: 'operator' },
    })
    const again = await s.run('release', '--stream', 'a')
    assert.equal(again.status, 1)
    assert.equal(again.json.kind, 'not_parked')
    assert.equal(
      (await s.run('admit', '--stream', 'b', '--priority', 'normal', '--mode', 'bogus')).status,
      2,
    )
  })

  test("a run never counts its own dispatcher's pre-enqueue checks as work ahead", async t => {
    const s = sandbox(t)
    s.lease(process.pid) // held by this CLI's owner (`process.ppid` = this test process): a sibling check
    const quiet = await admit(s, 'self') // zero landings in the hour, empty queue
    assert.equal(quiet.status, 0, quiet.stderr)
    assert.deepEqual(quiet.json, {
      kind: 'admit',
      stream: 'self',
      why: { kind: 'under_target', predictedWaitMin: 0, targetMin: 15 },
    })
    // Self-exclusion on its own (not the idle-train rule): a landing in the hour, so a self-count predicts 60 min.
    s.landing('agents/old', Date.now() - 50 * MIN)
    assert.equal((await admit(s, 'self')).json.kind, 'admit')
    assert.equal((await s.run('status')).json.workAhead.preEnqueue, 1) // observers still see it
  })

  test("a re-dispatched stream's own live ticket is not work ahead of it", async t => {
    const s = sandbox(t)
    s.queue([{ branch: 'agents/fx', stream: 'fx', state: 'queued' }]) // zero landings: stalled for anyone else
    assert.notEqual(
      (await admit(s, 'fx', 'critical')).json.kind,
      'park',
      'parked on its own ticket',
    )
    assert.equal((await admit(s, 'other')).json.kind, 'park')
  })

  test('parallel sibling nodes of one DAG run both admit instead of parking on each other', async t => {
    const s = sandbox(t)
    const dispatcher = foreignPid(t) // the DAG run's own dispatcher (not this CLI's owner)
    dagRun(
      s,
      'run1',
      [node('healthy', 'active', 'implement'), node('bad', 'active', 'implement')],
      dispatcher,
    )
    s.lease(dispatcher) // a third sibling already in its pre-enqueue check
    const quiet = await Promise.all([admit(s, 'healthy'), admit(s, 'bad')])
    assert.deepEqual(
      quiet.map(r => [r.json.stream, r.json.kind]),
      [
        ['healthy', 'admit'],
        ['bad', 'admit'],
      ],
    )
    s.landing('agents/old', Date.now() - 50 * MIN) // a sibling self-count would predict 60 min here
    const busy = await Promise.all([admit(s, 'healthy'), admit(s, 'bad')])
    assert.deepEqual(
      busy.map(r => r.json.kind),
      ['admit', 'admit'],
    )
    for (const r of [...quiet, ...busy])
      assert.notEqual(r.json.kind, 'park', `${r.json.stream} parked on its own DAG run`)
    // Negative control: another dispatcher's check is work ahead of an outside run, and so are run1's.
    s.lease(foreignPid(t))
    const outsider = await admit(s, 'outsider')
    assert.equal(outsider.json.kind, 'park', JSON.stringify(outsider.json))
    assert.equal(outsider.json.workAhead.preEnqueue, 2)
  })

  test('a corrupt or unreadable DAG run entry is skipped and reported, never failing the admission open', async t => {
    const s = sandbox(t)
    overTarget(s)
    mkdirSync(join(s.state, 'dag-runs', 'torn'), { recursive: true })
    writeFileSync(join(s.state, 'dag-runs', 'torn', 'meta.json'), '{"version":1,"runId"')
    mkdirSync(join(s.state, 'dag-runs', 'isdir', 'meta.json'), { recursive: true }) // EISDIR
    dagRun(s, 'good', [node('self', 'active', 'implement')], foreignPid(t))
    const r = await admit(s, 'a')
    assert.equal(r.json.kind, 'park', JSON.stringify(r.json)) // the real pressure, not fail_open
    assert.match(r.stderr, /DISPATCH_BACKPRESSURE_DAG_RUN_SKIPPED run=isdir .*EISDIR/)
    assert.match(r.stderr, /DISPATCH_BACKPRESSURE_DAG_RUN_SKIPPED run=torn /)
    const st = await s.run('status')
    assert.equal(st.json.inputError, null)
    assert.deepEqual(
      st.json.skippedDagRuns.map((x: string) => x.split(':')[0]),
      ['isdir', 'torn'],
    )
  })

  test('a quiet hour with an idle train admits; a quiet hour with queued work still parks', async t => {
    const s = sandbox(t)
    s.landing('agents/last-night', Date.now() - 3 * 60 * MIN)
    s.lease(foreignPid(t)) // work ahead (a pre-enqueue check), but nothing on the train
    const idle = await admit(s, 'a')
    assert.deepEqual(idle.json, {
      kind: 'admit',
      stream: 'a',
      why: { kind: 'under_target', predictedWaitMin: 0, targetMin: 15 },
    })
    assert.notEqual(idle.json.kind, 'park', 'a quiet hour with an idle train parked a run')
    s.queue(queued(1))
    const busy = await admit(s, 'b')
    assert.equal(busy.json.kind, 'park')
    assert.equal(busy.json.predictedWaitMin, null) // stalled
    assert.equal((await s.run('status')).json.prediction, 'stalled')
  })

  test('QUEUE-DRAIN: while over target 5 landings release 4 parked runs (priority, then oldest), 10 release 8', async t => {
    const s = sandbox(t)
    s.queue(queued(40)) // 40 / <=13 landings an hour: always far over target here
    s.landing('agents/old', Date.now() - 50 * MIN)
    s.landing('agents/early', Date.now() - 40 * MIN) // nobody parked yet: never advances the drain cycle
    const parkAll = async (runs: readonly (readonly [string, string])[]) => {
      for (const [stream, prio] of runs)
        assert.equal((await admit(s, stream, prio)).json.kind, 'park', stream)
    }
    await parkAll([
      ['n1', 'normal'],
      ['h1', 'high'],
      ['n2', 'normal'],
      ['c', 'critical'],
      ['h2', 'high'],
      ['n3', 'normal'],
    ])
    const land = (n: number, tag: string) => {
      for (let i = 0; i < n; i++) s.landing(`agents/${tag}${i}`, Date.now() + 1)
    }
    land(5, 'a')
    assert.equal((await admit(s, 'n3')).json.kind, 'park') // persists the reconcile rows
    const drained = () =>
      s
        .ledger()
        .filter(r => r.kind === 'release' || r.kind === 'hold')
        .map(r => [r.kind, r.stream])
    assert.deepEqual(drained(), [
      ['release', 'c'],
      ['release', 'h1'],
      ['release', 'h2'],
      ['release', 'n1'],
      ['hold', 'n2'], // the 5th landing drains the queue: n2 stays first in line
    ])
    await parkAll([
      ['m1', 'normal'],
      ['m2', 'normal'],
      ['m3', 'normal'],
      ['m4', 'normal'],
    ])
    land(5, 'b')
    const st = await s.run('status')
    assert.deepEqual(
      st.json.parked.map((p: { stream: string }) => p.stream),
      ['m3', 'm4'],
    )
    assert.equal((await admit(s, 'm4')).json.kind, 'park')
    const rows = drained()
    assert.equal(rows.filter(([k]) => k === 'release').length, 8)
    assert.ok(
      !rows.slice(0, 5).every(([k]) => k === 'release'),
      'every landing released a run (no drain)',
    )
    assert.deepEqual(rows.slice(5), [
      ['release', 'n2'],
      ['release', 'n3'],
      ['release', 'm1'],
      ['release', 'm2'],
      ['hold', 'm3'],
    ])
    assert.equal((await admit(s, 'n2')).json.why.kind, 'released')
  })
})

describe('merge-train-pressure ledger replay (abandon / no banking)', () => {
  const at = '2026-01-01T00:00:00.000Z'
  const park = (stream: string, ownerPid: number): LedgerRow => ({
    v: 1,
    at,
    kind: 'park',
    stream,
    priority: 'normal',
    mode: 'implement',
    ownerPid,
    predictedWaitMin: 90,
    position: 1,
    workAhead: { queued: 1, inFlight: 0, preEnqueue: 0, total: 1 } as ParkRow['workAhead'],
    landingsLastHour: 0,
  })
  const op = (stream: string): LedgerRow => ({
    v: 1,
    at,
    kind: 'release',
    stream,
    cause: { kind: 'operator' },
  })

  test('a release for a stream that is not parked is never banked', () => {
    const st = replay([op('a')])
    assert.equal(st.streams.has('a'), false)
    assert.equal(st.lastRelease, null)
  })

  test('an abandoned park drops without granting a release, and a stale release after it is ignored', () => {
    const st = replay([
      park('a', 4242),
      { v: 1, at, kind: 'drop', stream: 'a', reason: 'abandoned', ownerPid: 4242 },
      op('a'),
    ])
    assert.equal(st.streams.get('a')?.kind, undefined)
    assert.equal(st.lastRelease, null)
  })

  test('a released stream remembers the parked owner it freed', () => {
    const st = replay([park('a', 4242), op('a')])
    const s = st.streams.get('a')
    assert.equal(s?.kind, 'released')
    assert.notEqual(s?.kind === 'released' ? s.ownerPid : -1, 0)
  })
})
