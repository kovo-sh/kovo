/**
 * velocity-watchdog `critical_path_straggler` (CRITICAL_PATH_STRAGGLER): the pure detector over live DAG views, the
 * dag-runs + worker-registry reader, and the real CLI end to end (real `git` worktree commit time, PATH `ps` shim).
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  CRITICAL_PATH_STRAGGLER_THRESHOLD_MS,
  detectCriticalPathStragglers,
  scanCriticalPathStragglers,
  type StragglerDagNode,
} from '../scripts/lib/velocity-watchdog-straggler.mts'
import { openDagRun } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/velocity-watchdog.mjs')
const NOW = Date.parse('2026-12-15T12:00:00Z')
const MIN = 60_000
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'vw-straggler-'))
  roots.push(d)
  return d
}

const node = (
  id: string,
  status: string,
  extra: Partial<StragglerDagNode> = {},
): StragglerDagNode => ({
  id,
  stream: null,
  status,
  dependsOn: [],
  leaseWait: [],
  afterBranches: [],
  ...extra,
})
const runWith = (blocker: Partial<StragglerDagNode>, waiters: StragglerDagNode[]) => [
  {
    runId: 'run-a',
    closed: false,
    nodes: [node('blocker', 'active', { stream: 'bf-x', ...blocker }), ...waiters],
  },
]

describe('detectCriticalPathStragglers', () => {
  it('fires at >= 25m since start with >= 2 waiters (dependsOn + leaseWait, transitive)', () => {
    const runs = runWith({ startedAt: NOW - 26 * MIN }, [
      node('dep', 'pending', { dependsOn: ['blocker'] }),
      node('lease', 'pending', { leaseWait: ['blocker'] }),
      node('grand', 'pending', { dependsOn: ['dep'] }),
      node('done', 'ok', { dependsOn: ['blocker'] }),
    ])
    const [f, ...rest] = detectCriticalPathStragglers(runs, NOW)
    assert.equal(rest.length, 0)
    assert.deepEqual(f, {
      kind: 'CRITICAL_PATH_STRAGGLER',
      runId: 'run-a',
      jobId: 'blocker',
      stream: 'bf-x',
      elapsedMin: 26,
      blockedDownstreamCount: 3,
      blockedIds: ['dep', 'lease', 'grand'],
      hint: 'checkpoint or split critical-path blocker',
    })
    assert.equal(CRITICAL_PATH_STRAGGLER_THRESHOLD_MS, 25 * MIN)
  })

  it('exactly 25m fires; a recent commit resets the clock (clear)', () => {
    const waiters = [
      node('w1', 'pending', { dependsOn: ['blocker'] }),
      node('w2', 'pending', { dependsOn: ['blocker'] }),
    ]
    assert.equal(
      detectCriticalPathStragglers(runWith({ startedAt: NOW - 25 * MIN }, waiters), NOW).length,
      1,
    )
    const committed = runWith({ startedAt: NOW - 60 * MIN, lastCommitAt: NOW - 5 * MIN }, waiters)
    assert.deepEqual(detectCriticalPathStragglers(committed, NOW), [])
  })

  it('< 25m with many waiters stays clear; stragglerThresholdMs is configurable', () => {
    const waiters = ['a', 'b', 'c'].map(id => node(id, 'pending', { dependsOn: ['blocker'] }))
    const runs = runWith({ startedAt: new Date(NOW - 24 * MIN).toISOString() }, waiters)
    assert.deepEqual(detectCriticalPathStragglers(runs, NOW), [])
    const tight = detectCriticalPathStragglers(runs, NOW, { stragglerThresholdMs: 10 * MIN })
    assert.equal(tight[0]?.blockedDownstreamCount, 3)
  })

  it('>= 25m with 0 or 1 waiter stays clear (finished / running dependents are not waiting)', () => {
    const old = { startedAt: NOW - 90 * MIN }
    assert.deepEqual(detectCriticalPathStragglers(runWith(old, []), NOW), [])
    const one = [
      node('w1', 'pending', { dependsOn: ['blocker'] }),
      node('ok', 'ok', { dependsOn: ['blocker'] }),
      node('other', 'pending', { dependsOn: ['elsewhere'] }),
    ]
    assert.deepEqual(detectCriticalPathStragglers(runWith(old, one), NOW), [])
  })

  it('counts cross-DAG afterBranches waiters on agents/<stream>; ignores closed runs and unknown starts', () => {
    const runs = [
      ...runWith({ startedAt: NOW - 30 * MIN }, [
        node('w1', 'pending', { dependsOn: ['blocker'] }),
      ]),
      {
        runId: 'run-b',
        nodes: [
          node('x', 'pending', { afterBranches: ['agents/bf-x'] }),
          node('y', 'pending', { afterBranches: ['agents/nope'] }),
        ],
      },
      {
        runId: 'run-c',
        closed: true,
        nodes: [node('z', 'pending', { afterBranches: ['agents/bf-x'] })],
      },
    ]
    const [f] = detectCriticalPathStragglers(runs, NOW)
    assert.deepEqual(f?.blockedIds, ['w1', 'run-b/x'])
    const unknown = runWith({}, [
      node('w1', 'pending', { dependsOn: ['blocker'] }),
      node('w2', 'pending', { dependsOn: ['blocker'] }),
    ])
    assert.deepEqual(detectCriticalPathStragglers(unknown, NOW), [])
  })

  it('counts afterBranches waiters parked in queueWait (active) and named by bare <stream>', () => {
    const runs = [
      ...runWith({ startedAt: NOW - 30 * MIN }, [
        // Started past its dependsOn: an active same-run dependent is not waiting.
        node('started', 'active', { dependsOn: ['blocker'] }),
      ]),
      {
        runId: 'run-b',
        nodes: [
          node('parked', 'active', { afterBranches: ['agents/bf-x'] }),
          node('bare', 'pending', { afterBranches: ['bf-x'] }),
          node('done', 'ok', { afterBranches: ['bf-x'] }),
        ],
      },
    ]
    const [f] = detectCriticalPathStragglers(runs, NOW)
    assert.equal(f?.jobId, 'blocker')
    assert.deepEqual([...(f?.blockedIds ?? [])].sort(), ['run-b/bare', 'run-b/parked'])
    // Clean twin: neither waiter alone reaches the >= 2 trip point.
    const solo = runs.map(r =>
      r.runId === 'run-b' ? { ...r, nodes: r.nodes.filter(n => n.id !== 'parked') } : r,
    )
    assert.deepEqual(detectCriticalPathStragglers(solo, NOW), [])
  })
})

function writeRun(
  dir: string,
  runId: string,
  pid: number,
  nodes: Record<string, unknown>[],
  closed = false,
) {
  mkdirSync(join(dir, runId), { recursive: true })
  const meta = {
    version: 1,
    runId,
    pid,
    startTs: NOW - 60 * MIN,
    repo: '/r',
    ownerRoom: null,
    baseRef: 'x',
  }
  Object.assign(meta, { waveTitle: '', appendDeadlineTs: null, closed, closedTs: null, nodes })
  writeFileSync(join(dir, runId, 'meta.json'), JSON.stringify(meta))
}
const liveNode = (id: string, status: string, stream: string | null, dependsOn: string[] = []) => ({
  id,
  stream,
  status,
  lease: null,
  mode: 'implement',
  dependsOn,
  leaseWait: [],
  afterBranches: [],
})

describe('scanCriticalPathStragglers (dag-runs + registry reader)', () => {
  const nodes = [
    liveNode('blocker', 'active', 'bf-x'),
    liveNode('w1', 'pending', 'w1', ['blocker']),
    liveNode('w2', 'pending', 'w2', ['blocker']),
  ]
  const base = (dagRunsDir: string, startedAt: string) => ({
    dagRunsDir,
    registryRows: [{ stream: 'bf-x', worktree: '/wt/bf-x', startedAt, status: 'running' }],
    nowMs: NOW,
    isAlive: (pid: number) => pid === 7,
    stragglerThresholdMs: CRITICAL_PATH_STRAGGLER_THRESHOLD_MS,
    commitProbe: () => NOW - 120 * MIN,
  })

  it('maps a straggler to a watchdog signal; dead-pid and closed runs are skipped', () => {
    const dir = tmp()
    writeRun(dir, 'run-live', 7, nodes)
    writeRun(dir, 'run-dead', 8, nodes)
    writeRun(dir, 'run-closed', 7, nodes, true)
    const signals = scanCriticalPathStragglers(base(dir, new Date(NOW - 40 * MIN).toISOString()))
    assert.equal(signals.length, 1)
    assert.equal(signals[0]!.signal, 'critical_path_straggler')
    assert.equal(signals[0]!.code, 'CRITICAL_PATH_STRAGGLER')
    assert.equal(signals[0]!.job, 'bf-x')
    assert.equal(signals[0]!.elapsedSec, 40 * 60)
    assert.deepEqual(signals[0]!.detail.blockedIds, ['w1', 'w2'])
    assert.equal(signals[0]!.detail.thresholdMin, 25)
  })

  it('no registry row (no attested start) and a missing dag-runs dir are clear; malformed meta throws', () => {
    const dir = tmp()
    writeRun(dir, 'run-live', 7, nodes)
    assert.deepEqual(scanCriticalPathStragglers({ ...base(dir, ''), registryRows: [] }), [])
    assert.deepEqual(scanCriticalPathStragglers(base(join(dir, 'absent'), '')), [])
    mkdirSync(join(dir, 'run-bad'))
    writeFileSync(join(dir, 'run-bad', 'meta.json'), '{"version":1}')
    assert.throws(() => scanCriticalPathStragglers(base(dir, '')), /malformed meta\.json/)
  })
})

describe('scanCriticalPathStragglers over the real DAG-run meta.json writer (openDagRun)', () => {
  const job = (stream: string) => ({ stream, promptFile: '/p', model: 'm', mode: 'implement' })
  const open = (stateDir: string) =>
    openDagRun({
      env: { KOVO_STATE_DIR: stateDir },
      repo: '/r',
      baseRef: 'HEAD',
      waveTitle: 'w',
      appendWindowSec: 0,
      normalizeJob: () => {
        throw new Error('no appends in this test')
      },
      UsageError: Error,
      say: () => {},
    })
  const state = (nodes: Record<string, unknown>[], started: string[]) => ({
    nodes: nodes.map(n => ({ kind: 'job' as const, dependsOn: [], ...n }) as never),
    started: new Set(started),
    results: new Map(),
    pump: () => {},
    isAborted: () => false,
  })

  it('a cross-run afterBranches waiter persisted by the producer counts toward the blocker', () => {
    const stateDir = tmp()
    const a = open(stateDir)
    a.start(
      state(
        [
          { id: 'blocker', job: job('bf-x') },
          { id: 'w1', job: job('w1'), dependsOn: ['blocker'] },
        ],
        ['blocker'],
      ),
    )
    const b = open(stateDir)
    b.start(state([{ id: 'x', job: job('x'), afterBranches: ['agents/bf-x'] }], []))
    const signals = scanCriticalPathStragglers({
      dagRunsDir: join(stateDir, 'dag-runs'),
      registryRows: [
        {
          stream: 'bf-x',
          worktree: '/wt/bf-x',
          startedAt: new Date(NOW - 40 * MIN).toISOString(),
          status: 'running',
        },
      ],
      nowMs: NOW,
      isAlive: pid => pid === process.pid,
      stragglerThresholdMs: CRITICAL_PATH_STRAGGLER_THRESHOLD_MS,
      commitProbe: () => null,
    })
    a.close()
    b.close()
    assert.equal(signals.length, 1)
    // run dirs sort by runId (same-second ids differ only in a random suffix), so compare as a set
    assert.deepEqual([...signals[0]!.detail.blockedIds].sort(), [`${b.runId}/x`, 'w1'].sort())
    assert.equal(signals[0]!.detail.blockedDownstreamCount, 2)
  })
})

function git(cwd: string, args: string[], env: Record<string, string> = {}) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...env } })
  assert.equal(r.status, 0, r.stderr)
}

describe('velocity-watchdog CLI: CRITICAL_PATH_STRAGGLER end to end', () => {
  function cluster(commitAgoMin: number) {
    const root = tmp()
    const stateDir = join(root, 'state')
    const wt = join(root, 'wt-bf-x')
    for (const d of [
      join(stateDir, 'worker-logs'),
      join(root, 'git'),
      join(root, 'logs'),
      join(root, 'bin'),
      wt,
    ])
      mkdirSync(d, { recursive: true })
    git(wt, ['init', '-q'])
    const when = `${Math.floor((Date.now() - commitAgoMin * MIN) / 1000)} +0000`
    const id = {
      GIT_AUTHOR_NAME: 't',
      GIT_AUTHOR_EMAIL: 't@t',
      GIT_COMMITTER_NAME: 't',
      GIT_COMMITTER_EMAIL: 't@t',
    }
    git(wt, ['commit', '-q', '--allow-empty', '-m', 'wip'], {
      ...id,
      GIT_COMMITTER_DATE: when,
      GIT_AUTHOR_DATE: when,
    })
    const row = {
      stream: 'bf-x',
      worktree: wt,
      status: 'running',
      mode: 'research',
      pid: process.pid,
    }
    Object.assign(row, { startedAt: new Date(Date.now() - 60 * MIN).toISOString() })
    writeFileSync(
      join(stateDir, 'worker-registry.json'),
      JSON.stringify({ version: 1, workers: { 'bf-x': row } }),
    )
    writeRun(join(stateDir, 'dag-runs'), 'run-live', process.pid, [
      liveNode('blocker', 'active', 'bf-x'),
      liveNode('w1', 'pending', 'w1', ['blocker']),
      liveNode('w2', 'pending', 'w2', ['blocker']),
    ])
    writeFileSync(join(root, 'bin', 'ps'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
    return { root, stateDir }
  }
  const cli = (c: { root: string; stateDir: string }, extra: string[]) => {
    const args = [
      SCRIPT,
      '--scan-once',
      '--state-dir',
      c.stateDir,
      '--git-dir',
      join(c.root, 'git'),
    ]
    args.push(
      '--log-dir',
      join(c.root, 'logs'),
      '--worker-log-dir',
      join(c.stateDir, 'worker-logs'),
      ...extra,
    )
    const PATH = `${join(c.root, 'bin')}:${process.env.PATH ?? ''}`
    const env = {
      ...process.env,
      PATH,
      KOVO_TMPDIR: join(c.root, 'tmp'),
      KOVO_STATE_DIR: c.stateDir,
    }
    return spawnSync(process.execPath, args, { encoding: 'utf8', env })
  }

  it('--json: a 40m-stale worktree commit blocking 2 waiters exits 3 with the finding', () => {
    const r = cli(cluster(40), ['--json'])
    assert.equal(r.status, 3, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.equal(out.schema, 'kovo.velocity-watchdog/v1')
    const s = out.signals.find((x: { code: string }) => x.code === 'CRITICAL_PATH_STRAGGLER')
    assert.equal(s.signal, 'critical_path_straggler')
    assert.equal(s.detail.runId, 'run-live')
    assert.equal(s.detail.jobId, 'blocker')
    assert.equal(s.detail.blockedDownstreamCount, 2)
    assert.ok(s.detail.elapsedMin >= 39 && s.detail.elapsedMin <= 41, String(s.detail.elapsedMin))
  })

  it('human output names the signal, waiters, and hint; a fresh commit keeps the run healthy', () => {
    const r = cli(cluster(40), [])
    assert.equal(r.status, 3, r.stderr)
    assert.match(
      r.stdout,
      /SIGNAL critical_path_straggler job=bf-x code=CRITICAL_PATH_STRAGGLER .*blocked=w1,w2/,
    )
    assert.match(r.stdout, /hint="checkpoint or split critical-path blocker"/)
    const fresh = cli(cluster(3), [])
    assert.equal(fresh.status, 0, fresh.stdout + fresh.stderr)
    assert.equal(fresh.stdout, '')
  })
})
