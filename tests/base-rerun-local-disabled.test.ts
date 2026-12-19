/**
 * Base-commit test re-runs never run on this host when the pool registry disables `local`: rerunTestsOnBase
 * (merge-batch-main-red.mts) places them on a pool node instead (tests/base-rerun-pool-node.test.ts; the real
 * scheduler never spawns under node --test, so here it is unplaced: inconclusive, no worktree / runner spawn),
 * merge-batch's pool placement (merge-batch-remote-rerun.mts) tries every distinct remote before that pool-only
 * fallback, and the train
 * red-revert's bisect probes (merge-train-red-revert.mts) route through the same placement, so a red lock stays
 * fail-closed instead of re-running 3x per probe on the merge host. The fixture's own `scripts/run-fast-tests.sh`
 * appends to a marker file on every real local run: zero lines = zero local re-runs.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { rerunTestsOnBase, writeMainRedLock } from '../scripts/lib/merge-batch-main-red.mts'
import {
  BASE_RERUN_SENTINEL,
  makeRemoteRerunOnBase,
  type RunRemoteJob,
} from '../scripts/lib/merge-batch-remote-rerun.mts'
import { attemptRedRevert, defaultRedRevertDeps } from '../scripts/lib/merge-train-red-revert.mts'

const X = 'tests/x.test.ts'
const LOCAL_DISABLED = JSON.stringify({
  nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1'],
})
const LOCAL_ENABLED = JSON.stringify(['local', 'kovo-worker-1'])

function withEnv(t: TestContext, vars: Record<string, string | undefined>) {
  const prev = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  const set = (k: string, v: string | undefined) => {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  for (const [k, v] of Object.entries(vars)) set(k, v)
  t.after(() => {
    for (const [k, v] of Object.entries(prev)) set(k, v)
  })
}

/** Temp repo (green base + red head, X present) whose runner fails X and logs each local run to `marker`. */
function fixture(t: TestContext, registry: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-base-rerun-local-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const marker = join(root, 'local-runs.log')
  mkdirSync(join(state, 'tmp'), { recursive: true })
  mkdirSync(repo)
  withEnv(t, {
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(state, 'tmp'),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_COMPUTE_POOL: registry,
    CI: undefined,
    KOVO_POOL_OFF: undefined,
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const runner = [
    '#!/usr/bin/env bash',
    `echo "$2" >> ${JSON.stringify(marker)}`,
    `echo "TEST_FAIL ${X}: 1 of 1 test(s) failed: boom"`,
    'exit 1',
    '',
  ].join('\n')
  for (const [f, body] of Object.entries({ 'scripts/run-fast-tests.sh': runner, [X]: '// x\n' })) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), body)
  }
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const green = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'docs.md'), 'red\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'direct push')
  const red = git('rev-parse', 'HEAD')
  const localRuns = () =>
    existsSync(marker) ? readFileSync(marker, 'utf8').split('\n').filter(Boolean) : []
  const worktrees = () =>
    git('worktree', 'list', '--porcelain')
      .split('\n')
      .filter(l => l.startsWith('worktree '))
  return { root, repo, state, green, red, localRuns, worktrees }
}

/** A runRemoteJob fake: exit 75 (unreachable) for `down` hosts, else a completed remote run failing X. */
function fakeRemote(down: ReadonlySet<string>) {
  const calls: string[] = []
  const run: RunRemoteJob = async req => {
    calls.push(req.host)
    if (down.has(req.host)) return { ok: false, exitCode: 75, reason: 'unreachable' }
    req.stdout.write(`TEST_FAIL ${X}: 1 of 1 test(s) failed: boom\n${BASE_RERUN_SENTINEL}1\n`)
    return { ok: true, exitCode: 0 }
  }
  return { calls, run }
}

const placed = (hosts: readonly string[] | null, runRemoteJob: RunRemoteJob) =>
  makeRemoteRerunOnBase({
    pickHosts: async () => hosts,
    runRemoteJob,
    local: rerunTestsOnBase,
    exists: () => true,
    say: () => {},
    observe: () => {},
  })

test('rerunTestsOnBase: local disabled -> typed inconclusive, no worktree, runner never spawned', async t => {
  const f = fixture(t, LOCAL_DISABLED)
  const r = await rerunTestsOnBase({
    repo: f.repo,
    baseSha: f.red,
    files: [X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.ok(r.kind === 'inconclusive' && r.fault === 'remote', JSON.stringify(r))
  assert.deepEqual(f.localRuns(), [])
  assert.equal(f.worktrees().length, 1, 'no base worktree was added')
})

test('rerunTestsOnBase clean twin: local enabled -> the real local re-run reproduces X', async t => {
  const f = fixture(t, LOCAL_ENABLED)
  const r = await rerunTestsOnBase({
    repo: f.repo,
    baseSha: f.red,
    files: [X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.deepEqual(r, { kind: 'conclusive', value: { [X]: ['boom'] } })
  assert.deepEqual(f.localRuns(), [X])
})

test('rerunTestsOnBase: malformed registry fails closed (inconclusive setup), never a local run', async t => {
  const f = fixture(t, '{"nodes": 7}')
  const r = await rerunTestsOnBase({
    repo: f.repo,
    baseSha: f.red,
    files: [X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.ok(r.kind === 'inconclusive' && r.fault === 'setup', JSON.stringify(r))
  assert.deepEqual(f.localRuns(), [])
})

test('placement, local disabled: no pool node / every node unreachable -> inconclusive, zero local runs', async t => {
  const f = fixture(t, LOCAL_DISABLED)
  const req = {
    repo: f.repo,
    baseSha: f.red,
    files: [X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  }
  const none = fakeRemote(new Set())
  const r0 = await placed(null, none.run)(req)
  assert.ok(r0.kind === 'inconclusive' && r0.fault === 'remote', JSON.stringify(r0))
  assert.deepEqual(none.calls, [])
  const down = fakeRemote(new Set(['w1', 'w2']))
  const r1 = await placed(['w1', 'local', 'w2', 'w1'], down.run)(req)
  assert.ok(r1.kind === 'inconclusive' && r1.fault === 'remote', JSON.stringify(r1))
  assert.deepEqual(
    down.calls,
    ['w1', 'w2'],
    'each distinct remote tried once, `local` never picked',
  )
  assert.deepEqual(f.localRuns(), [])
})

test('placement: an unreachable node hands the re-run to the next remote, not to this host', async t => {
  const f = fixture(t, LOCAL_ENABLED)
  const remote = fakeRemote(new Set(['w1']))
  const r = await placed(
    ['w1', 'w2'],
    remote.run,
  )({ repo: f.repo, baseSha: f.red, files: [X], scope: { kind: 'any' as const }, ranOn: () => {} })
  assert.deepEqual(r, { kind: 'conclusive', value: { [X]: ['boom'] } })
  assert.deepEqual(remote.calls, ['w1', 'w2'])
  assert.deepEqual(f.localRuns(), [], 'local enabled, yet a reachable remote still wins')
})

test('red-revert, local disabled: bisect probes never re-run locally; the lock stays fail-closed', async t => {
  const f = fixture(t, LOCAL_DISABLED)
  const lockFile = join(f.state, 'main-red.lock')
  const queueFile = join(f.state, 'review-queue.json')
  writeFileSync(queueFile, JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: [] }))
  writeMainRedLock(lockFile, {
    base: 'main',
    baseSha: f.red,
    tests: [X],
    at: new Date().toISOString(),
  })
  const heal = {
    version: 1,
    consecutive: 1,
    runs: {},
    lastGreen: { runId: '1', sha: f.green, at: '' },
  }
  writeFileSync(join(f.state, 'ci-heal-state.json'), JSON.stringify(heal))
  const lines: string[] = []
  const deps = await defaultRedRevertDeps(
    { repo: f.repo, base: 'main', remoteGate: 'local', push: false },
    {
      lockFile,
      stateDir: f.state,
      queueFile,
      env: process.env,
      acquireLock: () => ({ release() {} }),
      log: line => lines.push(line),
      abortSignal: new AbortController().signal,
    },
  )
  const rec = await attemptRedRevert(deps)
  assert.ok(rec && rec.outcome === 'FAIL_CLOSED', `${JSON.stringify(rec)}\n${lines.join('\n')}`)
  assert.equal(rec.reason, 'inconclusive')
  assert.match(rec.detail, /local node disabled/)
  assert.deepEqual(f.localRuns(), [])
  assert.ok(existsSync(lockFile), 'the red lock stays: the train keeps idling on it')
})
