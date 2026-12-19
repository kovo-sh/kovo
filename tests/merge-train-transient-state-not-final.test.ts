/**
 * QA bug hunt 5f6f7f95e: merge paths never read a transient merge outcome (queued / claimed / in flight, deferred
 * behind a red lock, or no verdict: merge lock busy, base moved) as final. One shared classifier
 * (merge-train-terminal-state.mts) decides terminal vs transient; both call sites keep waiting within their deadline:
 *   - kovo-dispatch-dag `waitRedMainThenRemerge` (injected clock / sleep / re-merge);
 *   - merge-train-red-revert's revert landing (real git fixture + real local base re-run bisect; the gate
 *     `runMergeBatch` is the stubbed boundary).
 * A transient outcome followed by a landing reports landed; one still transient at the deadline is a typed non-landed
 * outcome, never a guessed final state.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, test, type TestContext } from 'node:test'
import { rerunTestsOnBase, writeMainRedLock } from '../scripts/lib/merge-batch-main-red.mts'
import { attemptRedRevert, type RedRevertRecord } from '../scripts/lib/merge-train-red-revert.mts'
import {
  type MergeOutcomeState,
  classifyMergeOutcome,
  settleMerge,
} from '../scripts/lib/merge-train-terminal-state.mts'

type Rec = Record<string, any>
const dag = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag.mjs', import.meta.url).href
)) as Rec

describe('classifyMergeOutcome: one terminality classifier', () => {
  const cases: [string, string | null, MergeOutcomeState][] = [
    ['MERGED', null, { kind: 'landed', status: 'MERGED' }],
    ['NOOP', null, { kind: 'landed', status: 'NOOP' }],
    ['STILL_QUEUED', null, { kind: 'transient', status: 'STILL_QUEUED', cause: 'train_owned' }],
    [
      'BLOCKED_RED_MAIN',
      null,
      { kind: 'transient', status: 'BLOCKED_RED_MAIN', cause: 'red_lock' },
    ],
    [
      'GATE_FAILED',
      'tests/a.test.ts',
      { kind: 'transient', status: 'GATE_FAILED', cause: 'red_lock' },
    ],
    [
      'GATE_UNAVAILABLE',
      null,
      { kind: 'transient', status: 'GATE_UNAVAILABLE', cause: 'no_verdict' },
    ],
    ['LOCK_TIMEOUT', null, { kind: 'transient', status: 'LOCK_TIMEOUT', cause: 'no_verdict' }],
    ['BASE_MOVED', null, { kind: 'transient', status: 'BASE_MOVED', cause: 'no_verdict' }],
    ['GATE_FAILED', null, { kind: 'failed', status: 'GATE_FAILED' }],
    ['FF_FAILED', null, { kind: 'failed', status: 'FF_FAILED' }],
    ['UNRESOLVED', null, { kind: 'failed', status: 'UNRESOLVED' }],
    ['INVALID_SUMMARY rc=1 base', null, { kind: 'failed', status: 'INVALID_SUMMARY rc=1 base' }],
  ]
  for (const [status, mainRed, want] of cases)
    it(`${status}${mainRed ? ' + mainRed' : ''} -> ${want.kind}`, () =>
      assert.deepEqual(classifyMergeOutcome({ status, mainRed }), want))
})

describe('settleMerge: transient re-runs within the deadline', () => {
  const clockWait = (budgetMs: number, signal = new AbortController().signal) => {
    let t = 0
    return {
      budgetMs,
      pollMs: 10,
      nowMs: () => t,
      sleep: async (ms: number) => void (t += ms),
      signal,
    }
  }
  const classify = (status: string) => classifyMergeOutcome({ status, mainRed: null })
  it('transient then landed -> terminal landed', async () => {
    const seq = ['GATE_UNAVAILABLE', 'STILL_QUEUED', 'MERGED']
    const s = await settleMerge(
      async () => seq.shift() ?? 'X',
      classify,
      clockWait(1000),
      () => {},
    )
    assert.equal(s.kind, 'terminal')
    assert.equal(s.state.kind, 'landed')
  })
  it('still transient at the deadline -> deadline variant, never terminal', async () => {
    let n = 0
    const s = await settleMerge(
      async () => (n++, 'BASE_MOVED'),
      classify,
      clockWait(50),
      () => {},
    )
    assert.equal(s.kind, 'deadline')
    assert.equal(s.state.kind, 'transient')
    assert.equal(n, 6, 'first attempt + one re-run per poll within the 50ms budget')
  })
  it('an abort mid-wait -> aborted variant', async () => {
    const ctl = new AbortController()
    const s = await settleMerge(
      async () => 'STILL_QUEUED',
      classify,
      { ...clockWait(1000, ctl.signal), sleep: async () => ctl.abort() },
      () => {},
    )
    assert.equal(s.kind, 'aborted')
  })
})

describe('DAG red-main wait: every transient re-merge outcome is re-checked', () => {
  const row = () => ({ stream: 's', branch: 'agents/s', exit: 1, detail: 'blocked-red-main' })
  const out = (status: string) => ({ exit: status === 'MERGED' ? 0 : 1, status, line: status })
  async function wait(outcomes: Rec[], waitSec: number) {
    const dir = mkdtempSync(join(tmpdir(), 'dag-transient-final-'))
    try {
      let t = 0
      let remerges = 0
      const said: string[] = []
      const r = await dag.waitRedMainThenRemerge(row(), {
        lockFile: join(dir, 'main-red.lock'), // never created
        waitSec,
        pollMs: 1000,
        now: () => t,
        sleep: async (ms: number) => void (t += ms),
        remerge: async () => (remerges++, outcomes.shift() ?? out('GATE_UNAVAILABLE')),
        say: (l: string) => said.push(l),
      })
      return { r, remerges, said }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
  it('queued / lock busy / base moved, then landed -> landed', async () => {
    const seq = ['STILL_QUEUED', 'GATE_UNAVAILABLE', 'LOCK_TIMEOUT', 'BASE_MOVED', 'MERGED']
    const w = await wait(seq.map(out), 60)
    assert.equal(w.r.exit, 0, w.said.join('\n'))
    assert.equal(w.r.detail, null)
    assert.equal(w.remerges, 5)
    assert.ok(w.said.some(l => l.includes('DAG_WAIT_TRANSIENT job=s status=LOCK_TIMEOUT')))
  })
  it('no verdict past the deadline -> typed merge-unsettled, never merge-failed or landed', async () => {
    const w = await wait([], 5)
    assert.equal(w.r.exit, 1)
    assert.equal(w.r.detail, 'merge-unsettled')
    assert.ok(w.remerges >= 2 && w.remerges <= 6, `bounded by waitSec / pollMs, got ${w.remerges}`)
  })
})

// ---- red-revert landing: real git fixture whose runner fails a test iff `broken/<basename>` exists ----
const A = 'tests/a.test.ts'
const RUNNER = [
  '#!/usr/bin/env bash',
  'rc=0',
  'for f in ${2//,/ }; do',
  '  if [ -f "broken/$(basename "$f")" ]; then echo "TEST_FAIL $f: 1 of 1 test(s) failed: boom"; rc=1',
  '  else echo "PASS $f:"; fi',
  'done',
  'exit $rc',
  '',
].join('\n')

function withEnv(t: TestContext, vars: Record<string, string>) {
  const prev = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  Object.assign(process.env, vars)
  t.after(() => {
    for (const [k, v] of Object.entries(prev))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
}

type Row = { verdict: 'reported' | 'unreported'; status: string; sha: string; note: string }

/** A red main whose culprit `agents/bad` the bisect isolates; the gate returns `gate(n, branch)` per attempt. */
function redFixture(
  t: TestContext,
  gate: (n: number, branch: string) => Row | 'land',
  budgetMs = 60_000,
) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-red-revert-transient-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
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
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: state,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  git('init', '-q', '-b', 'main')
  write('scripts/run-fast-tests.sh', RUNNER)
  write(A, '// a\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const green = git('rev-parse', 'main')
  const tickets: Record<string, unknown>[] = []
  const land = (branch: string, files: Record<string, string>) => {
    git('checkout', '-q', '-b', branch, 'main')
    for (const [rel, text] of Object.entries(files)) write(rel, text)
    git('add', '-A')
    git('commit', '-q', '-m', branch)
    const head = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    tickets.push({
      branch,
      sha: head,
      state: 'landed',
      status: 'MERGED',
      landedSha: git('rev-parse', 'main'),
    })
  }
  land('agents/ok1', { 'docs/one.md': 'one\n' })
  land('agents/bad', { 'broken/a.test.ts': 'x\n' })
  const queueFile = join(state, 'merge-train-queue.json')
  writeFileSync(
    queueFile,
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: tickets }),
  )
  const lockFile = join(state, 'main-red.lock')
  const red = git('rev-parse', 'main')
  writeMainRedLock(lockFile, {
    base: 'main',
    baseSha: red,
    tests: [A],
    at: new Date().toISOString(),
  })
  const lines: string[] = []
  let gateRuns = 0
  let clock = 0
  const attempt = () =>
    attemptRedRevert({
      repo,
      base: 'main',
      push: false,
      lockFile,
      stateDir: state,
      queueFile,
      greenBound: () => green,
      rerunOnBase: rerunTestsOnBase,
      runMergeBatch: async branch => {
        const r = gate(gateRuns++, branch)
        if (r !== 'land') return r
        git('merge', '-q', '--ff-only', branch)
        return { verdict: 'reported', status: 'MERGED', sha: git('rev-parse', 'main'), note: '' }
      },
      landingWait: {
        budgetMs,
        pollMs: 1000,
        nowMs: () => clock,
        sleep: async ms => void (clock += ms),
        signal: new AbortController().signal,
      },
      acquireLock: () => ({ release() {} }),
      log: line => lines.push(line),
      now: () => '2026-12-15T00:00:00.000Z',
    })
  return { git, attempt, lines, red, lockFile, gateRuns: () => gateRuns }
}

const busy: Row = {
  verdict: 'reported',
  status: 'GATE_UNAVAILABLE',
  sha: '',
  note: 'merge lock not acquired; re-run',
}

async function revert(f: ReturnType<typeof redFixture>): Promise<RedRevertRecord> {
  const rec = await f.attempt()
  assert.ok(rec, f.lines.join('\n'))
  return rec
}

test('red-revert: merge lock busy, then landed -> REVERTED (never land_failed)', async t => {
  const f = redFixture(t, n => (n < 2 ? busy : 'land'))
  const rec = await revert(f)
  assert.equal(rec.outcome, 'REVERTED', `${JSON.stringify(rec)}\n${f.lines.join('\n')}`)
  assert.equal(f.gateRuns(), 3)
  assert.ok(
    f.lines.some(
      l => l.startsWith('RED_REVERT_LANDING_TRANSIENT') && l.includes('cause=no_verdict'),
    ),
  )
})

test('red-revert: still transient past the landing budget -> land_deadline, revert ref deleted', async t => {
  const f = redFixture(t, () => busy, 3000)
  const rec = await revert(f)
  assert.ok(rec.outcome === 'FAIL_CLOSED', JSON.stringify(rec))
  assert.equal(rec.reason, 'land_deadline', rec.detail)
  assert.ok(rec.detail.includes('GATE_UNAVAILABLE'), rec.detail)
  assert.equal(f.gateRuns(), 4, 'first gate + one re-run per poll within 3s')
  assert.equal(f.git('branch', '--list', 'agents/revert-*'), '', 'no revert branch left behind')
  assert.equal(f.git('rev-parse', 'main'), f.red, 'main untouched')
  assert.ok(existsSync(f.lockFile), 'the lock stays: fail closed')
})

test('red-revert: the validated lock cleared during a transient wait -> land_failed, no re-run', async t => {
  let lockFile = ''
  const f = redFixture(t, () => (rmSync(lockFile, { force: true }), busy))
  lockFile = f.lockFile
  const rec = await revert(f)
  assert.ok(rec.outcome === 'FAIL_CLOSED', JSON.stringify(rec))
  assert.equal(rec.reason, 'land_failed')
  assert.ok(rec.detail.includes('RED_LOCK_CHANGED'), rec.detail)
  assert.equal(f.gateRuns(), 1)
})
