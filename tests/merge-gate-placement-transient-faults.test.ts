/**
 * Merge-gate placement / classification transient faults never become branch blame or a stranded gate:
 *   1. An inconclusive base re-run (errored / killed) is not memoized as "not red": the classifier reports it as
 *      `inconclusive` (merge-batch -> GATE_UNAVAILABLE, no lock) and re-runs it on the next classify.
 *   2. A ledger write error in forceLocalLease is the `local_lease_unrecorded` failure (never a throw), so
 *      leaseLocalGate still resolves and the local gate runs with one logged reason.
 *   3. The merge-gate bounded wait re-polls exactly pool-headroom's CAPACITY_WAIT_REASONS (incl. nodes_unavailable).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseMergeBatchResultV1 } from '../scripts/lib/harness-contracts.mts'
import { type BaseRerun, createMainRedClassifier } from '../scripts/lib/merge-batch-main-red.mts'
import { leaseLocalGate } from '../scripts/lib/merge-gate-local-lease.mts'
import { forceLocalLease } from '../scripts/lib/pool-lease-rehome.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (rel: string) => import(pathToFileURL(join(ROOT, 'scripts', 'lib', rel)).href)
const X = 'tests/main-wide.test.ts'
const Y = 'tests/branch-break.test.ts'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function gateLog(dir: string, files: string[]): string {
  const p = join(dir, `gate-${files.length}-${Math.random().toString(36).slice(2)}.log`)
  writeFileSync(
    p,
    `${files.map(f => `  FAIL ${f} (1 unlisted / 1 cases, 1ms) — boom`).join('\n')}\n`,
  )
  return p
}

test('inconclusive base re-run: reported unknown, not memoized, re-run on the next classify', async t => {
  const dir = scratch(t, 'kovo-mg-transient-')
  const replies: BaseRerun[] = [
    { kind: 'inconclusive', fault: 'crash', detail: 'killed by SIGKILL after 1ms' },
    // 3 conclusive confirmation runs (>= 2/3 fail = red)
    { kind: 'conclusive', value: { [X]: [] } },
    { kind: 'conclusive', value: { [X]: [] } },
    { kind: 'conclusive', value: { [X]: [] } },
  ]
  const calls: string[][] = []
  const said: string[] = []
  const c = createMainRedClassifier({
    repo: dir,
    isKernelTest: () => false,
    openFlakyTests: () => new Set(),
    rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
    say: m => said.push(m),
    rerunOnBase: async req => {
      calls.push([...req.files])
      const r = replies.shift()
      assert.ok(r, 'unexpected extra base re-run')
      return r
    },
  })
  const first = await c.classify({ baseSha: 'b'.repeat(40), logPath: gateLog(dir, [X]) })
  assert.deepEqual([first.mainRed, first.inconclusive], [false, true])
  assert.match(first.note, /^MAIN_RED_UNKNOWN: .*inconclusive for tests\/main-wide\.test\.ts$/)
  assert.deepEqual(c.redOn('b'.repeat(40)), [], 'inconclusive is never memoized as red or not-red')
  assert.match(said.join('\n'), /inconclusive \(crash: killed by SIGKILL/)
  const second = await c.classify({ baseSha: 'b'.repeat(40), logPath: gateLog(dir, [X]) })
  assert.deepEqual([second.mainRed, second.inconclusive, second.tests], [true, false, [X]])
  assert.deepEqual(
    calls,
    [[X], [X], [X], [X]],
    'the inconclusive file is re-run, not served from the memo',
  )
  assert.deepEqual(c.redOn('b'.repeat(40)), [X])
})

test('a failing test conclusively green on base keeps branch blame even beside an inconclusive one', async t => {
  const dir = scratch(t, 'kovo-mg-transient-')
  const replies: BaseRerun[] = [
    { kind: 'conclusive', value: {} },
    { kind: 'conclusive', value: {} },
    { kind: 'conclusive', value: {} },
    { kind: 'inconclusive', fault: 'setup', detail: 'worktree add rc=128: boom' },
  ]
  const c = createMainRedClassifier({
    repo: dir,
    isKernelTest: () => false,
    openFlakyTests: () => new Set(),
    rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
    say: () => {},
    rerunOnBase: async () => replies.shift() ?? assert.fail('extra re-run'),
  })
  const base = 'c'.repeat(40)
  await c.classify({ baseSha: base, logPath: gateLog(dir, [Y]) }) // Y: conclusively not red on base
  const v = await c.classify({ baseSha: base, logPath: gateLog(dir, [X, Y]) })
  assert.deepEqual([v.mainRed, v.inconclusive, v.tests], [false, false, []])
})

test('CLI: base scoped runner killed mid-run -> GATE_UNAVAILABLE (no blame), no main-red.lock', t => {
  const repo = scratch(t, 'kovo-mg-transient-repo-')
  const state = scratch(t, 'kovo-mg-transient-state-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const files: Record<string, string> = {
    'scripts/run-fast-tests.sh': '#!/usr/bin/env bash\nkill -KILL $$\n',
    [X]: '// red on the tip\n',
  }
  for (const [f, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), body)
  }
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'b1')
  writeFileSync(join(repo, 'b1.txt'), 'b1')
  git('add', '-A')
  git('commit', '-q', '-m', 'b1')
  git('checkout', '-q', 'main')
  const r = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts', 'merge-batch.mjs'), 'b1', '--remote-gate', 'off', '--json'],
    {
      cwd: repo,
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        ...GIT_ENV,
        KOVO_TMPDIR: state,
        KOVO_GATE_STATE_DIR: state,
        KOVO_GATE_CACHE_BYPASS: '1',
        KOVO_MERGE_BATCH_GATE_CMD: `echo "  FAIL ${X} (1 unlisted / 1 cases, 5ms) — boom"; exit 1`,
        KOVO_NO_OPUS_REVIEW: '1',
        KOVO_MERGE_LOCK_WAIT_SEC: '0',
      },
    },
  )
  const parsed = parseMergeBatchResultV1(r.stdout)
  assert.ok(parsed.ok, parsed.ok ? '' : `${parsed.reason}\n${r.stderr}`)
  assert.deepEqual(
    parsed.value.results.map(row => [row.branch, row.status]),
    [['b1', 'GATE_UNAVAILABLE']],
  )
  assert.match(
    r.stderr,
    /base re-run on \w{8} inconclusive \(crash: base re-run: killed by SIGKILL/,
  )
  assert.equal(existsSync(join(state, 'main-red.lock')), false)
})

test('forceLocalLease: a ledger write error is the unrecorded failure, never a throw', t => {
  const dir = scratch(t, 'kovo-mg-transient-ledger-')
  writeFileSync(join(dir, 'file'), '')
  const got = forceLocalLease({
    env: { KOVO_POOL_LEASES_PATH: join(dir, 'file', 'sub', 'pool-leases.json') },
    jobKind: 'merge-gate',
    caller: 'test',
    ttlSec: 60,
    profile: { cores: 1, ramGb: 1, containers: 0 },
  })
  assert.equal(got.ok, false)
  assert.ok(!got.ok && got.reason === 'local_lease_unrecorded' && /ENOTDIR/.test(got.detail))
})

test('leaseLocalGate: ledger error still resolves a release and logs the reason (gate runs)', async t => {
  const dir = scratch(t, 'kovo-mg-transient-ledger-')
  writeFileSync(join(dir, 'file'), '')
  const prev = process.env.KOVO_POOL_LEASES_PATH
  process.env.KOVO_POOL_LEASES_PATH = join(dir, 'file', 'sub', 'pool-leases.json')
  t.after(() => {
    if (prev === undefined) delete process.env.KOVO_POOL_LEASES_PATH
    else process.env.KOVO_POOL_LEASES_PATH = prev
  })
  const lines: string[] = []
  const release = await leaseLocalGate({
    reason: 'no_remote_eligible',
    label: 'b1',
    log: m => lines.push(m),
  })
  release()
  assert.equal(lines.length, 1)
  assert.match(
    lines[0],
    /PLACE node=local job=merge-gate reason=no_remote_eligible lease=unrecorded ledger_error=".*ENOTDIR/,
  )
})

test('merge-gate bounded wait re-polls exactly the shared CAPACITY_WAIT_REASONS (nodes_unavailable too)', async () => {
  const [mgp, headroom] = await Promise.all([
    lib('merge-gate-placement.mjs'),
    lib('pool-headroom.mjs'),
  ])
  assert.equal('TRANSIENT_WAIT_REASONS' in mgp, false, 'no second hand-kept list')
  assert.ok(headroom.CAPACITY_WAIT_REASONS.includes('nodes_unavailable'))
  for (const reason of headroom.CAPACITY_WAIT_REASONS)
    assert.equal(mgp.isTransientWait({ action: 'wait', reason }), true, reason)
  assert.equal(mgp.isTransientWait({ action: 'wait', reason: 'no_eligible_node' }), false)
  let clock = 0
  const waits = [{ action: 'wait', reason: 'nodes_unavailable' }]
  const placed = await mgp.pickWithBoundedWait(
    async () => waits.shift() ?? { action: 'place', host: 'node-2' },
    {
      maxSec: 60,
      pollSec: 15,
      now: () => clock,
      sleep: async (ms: number) => void (clock += ms),
      log: () => {},
    },
  )
  assert.equal(placed.action, 'place')
})
