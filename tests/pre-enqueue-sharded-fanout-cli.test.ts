/**
 * Real-process E2E of the pre-enqueue fanout CLI (`node scripts/lib/pre-enqueue-sharded.mts pre-enqueue-fanout`) and
 * of `tryPreEnqueueFanout`, the coordinator that spawns it and decides which fanout results the merge train accepts.
 *
 * - The real CLI is spawned for its argv/stdin contract and its single-node exit (no fanout started).
 * - The acceptance gate is driven through a real child process standing in for the fanout CLI (its stdout is the
 *   orchestrator's wire output), pinning the primary-alone start: a started fanout with `sharded=1` is a verdict,
 *   while `sharded=0`, an incomplete exact cover, a non-zero exit, or an inconclusive primary-alone shard defer.
 * - `retryShard` (`pre-enqueue-shard-retry.mts`), the fanout's cross-node retry over its placement and run seams.
 *   Regression: shard 1's tsc + static checks were never retried and the single-node fallback is test-only, so one
 *   inconclusive checks run threw away an otherwise green sharded run. Now an inconclusive checks shard gets one
 *   cross-node retry in the full checks role, and only a second inconclusive defers.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { conclusive, inconclusive } from '../scripts/lib/merge-infra-verdict.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  type RetryJob,
  type RetryPlacement,
  retryShard,
  type ShardRetry,
} from '../scripts/lib/pre-enqueue-shard-retry.mts'
import type { RetryPick, ShardResult } from '../scripts/lib/pre-enqueue-shard-run.mts'
import { tryPreEnqueueFanout } from '../scripts/lib/pre-enqueue-sharded.mts'

const CLI = fileURLToPath(new URL('../scripts/lib/pre-enqueue-sharded.mts', import.meta.url))
const REPO = fileURLToPath(new URL('..', import.meta.url))
const SHA = (c: string) => c.repeat(40)
const FILES = ['tests/a.test.ts', 'tests/b.test.ts']
const PHASES = { plan: 0, setup: 0, tsc: 5, static: 3, tests: 7 }
const primary = { node: 'primary', host: 'primary.invalid' }
const gateFailures = {
  kind: 'sent',
  overlap: [],
  recent: [],
  recentOnce: [],
  unreadable: 0,
} as const
const range = {
  repo: REPO,
  main: SHA('a'),
  tip: SHA('b'),
  merged: SHA('c'),
  primary,
  gateFailures,
}

/** An environment where fanout may start: a peer beside the primary, leases on (outside the test runner). */
function fanoutEnv(): NodeJS.ProcessEnv {
  const {
    NODE_TEST_CONTEXT: _ctx,
    KOVO_PRE_ENQUEUE_NO_SHARD: _off,
    KOVO_POOL_LEASES_OFF: _l,
    ...env
  } = process.env
  return {
    ...env,
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'peer', host: 'peer.invalid' }] }),
    KOVO_POOL_LEASES_PATH: '/nonexistent/kovo-pool-leases.json',
  }
}

const stats = (selected: number, deferredBuild: number, selection: string) => ({
  elapsedMs: 1,
  selected,
  deferredBuild,
  selection,
})

/** A child standing in for the fanout CLI: it checks the request it got on stdin, then prints `outcome`. */
function standIn(outcome: unknown, exit = 0) {
  const script = `
    const req = JSON.parse(require('node:fs').readFileSync(0, 'utf8'))
    if (process.argv[1] !== 'pre-enqueue-fanout' || req.merged !== ${JSON.stringify(range.merged)} || 'tests' in req)
      { process.stderr.write('bad request'); process.exit(9) }
    process.stdout.write(${JSON.stringify(JSON.stringify(outcome))} + '\\n')
    process.exitCode = ${exit}
  `
  return (_cmd: string, args: string[], opts: Record<string, unknown>) => {
    assert.equal(args[0], CLI, 'tryPreEnqueueFanout spawns the real fanout CLI')
    return spawnSync(process.execPath, ['-e', script, ...args.slice(1)], opts as never) as never
  }
}

function fanout(spawn: Parameters<typeof tryPreEnqueueFanout>[2]['spawn'], env = fanoutEnv()) {
  const lines: string[] = []
  const r = tryPreEnqueueFanout(range, stats, {
    spawn,
    env,
    step: (_budget, run) => run(),
    say: l => void lines.push(l),
  })
  return { r, lines }
}

/** The fanout's wire outcome value: the plan it ran beside shard 1's checks, and its verdict. */
const fanned = (result: PreEnqueueResult, tests: readonly string[] = FILES) => ({
  plan: { tests: [...tests], selection: 'graph' },
  result,
})

const pass = (sharded: number, ran: readonly string[] = FILES): PreEnqueueResult => ({
  ok: true,
  tsc: 'ok',
  ran: [...ran],
  selected: ran.length,
  deferredBuild: 0,
  selection: 'sharded',
  elapsedMs: 0,
  sharded,
  phasesMs: PHASES,
})

test('real fanout CLI: an off-contract invocation fails, never printing a verdict', () => {
  const r = spawnSync(process.execPath, [CLI, 'pre-enqueue-fanout'], {
    input: JSON.stringify({ ...range, main: 'nope' }),
    env: fanoutEnv(),
    encoding: 'utf8',
  })
  assert.notEqual(r.status, 0)
  assert.equal(r.stdout, '')
  assert.match(r.stderr, /invalid pre-enqueue fanout invocation/)
})

test('real fanout CLI: with no shard peer it starts no fanout (conclusive null)', () => {
  const r = spawnSync(process.execPath, [CLI, 'pre-enqueue-fanout'], {
    input: JSON.stringify(range),
    env: {
      ...fanoutEnv(),
      KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'primary', host: 'primary.invalid' }] }),
    },
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(JSON.parse(r.stdout), { kind: 'conclusive', value: null })
})

test('tryPreEnqueueFanout over the real CLI: an unstarted fanout permits the ordinary single-node check', () => {
  const spawned: string[][] = []
  const { r } = fanout((cmd, args, opts) => {
    spawned.push(args)
    // The CLI's own ledger check parks the fanout before any remote plan + checks run starts.
    const env = { ...(opts.env as NodeJS.ProcessEnv), KOVO_POOL_LEASES_OFF: '1' }
    return spawnSync(cmd, args, { ...opts, env } as never) as never
  })
  assert.deepEqual(spawned, [[CLI, 'pre-enqueue-fanout']], 'the real fanout CLI ran')
  assert.equal(r, null)
})

test('primary-alone start: a complete sharded=1 pass is a verdict over the plan the fanout ran', () => {
  const { r } = fanout(standIn({ kind: 'conclusive', value: fanned(pass(1)) }))
  assert.equal(r?.kind, 'conclusive')
  assert.ok(r.kind === 'conclusive' && r.value.ok)
  assert.equal(r.value.sharded, 1)
  assert.deepEqual(r.value.ran, FILES)
  assert.equal(r.value.selection, 'graph')
  assert.ok(r.value.phasesMs && r.value.phasesMs.tsc === PHASES.tsc && r.value.phasesMs.plan >= 0)
})

test('primary-alone start: a conclusive sharded=1 failure refuses the branch', () => {
  const failure: PreEnqueueResult = {
    ok: false,
    reason: 'fast-test',
    detail: 'FAIL tests/a.test.ts',
    failedFiles: ['tests/a.test.ts'],
    firstError: 'boom',
    selected: 2,
    deferredBuild: 0,
    selection: 'sharded',
    elapsedMs: 0,
    sharded: 1,
  }
  const { r } = fanout(standIn({ kind: 'conclusive', value: fanned(failure) }))
  assert.ok(r?.kind === 'conclusive' && !r.value.ok)
  assert.equal(r.value.reason, 'fast-test')
})

test('fail closed: sharded=0, an inexact cover of the plan, or no plan is never accepted as a pass', () => {
  const values = [
    fanned(pass(0)),
    fanned(pass(1, [FILES[0]])),
    fanned(pass(1), [FILES[0]]),
    fanned(pass(1), [...FILES, 'tests/c.test.ts']),
    { result: pass(1) },
  ]
  for (const value of values) {
    const { r } = fanout(standIn({ kind: 'conclusive', value }))
    assert.equal(r?.kind, 'inconclusive', JSON.stringify(value))
    assert.ok(r.kind === 'inconclusive' && r.fault === 'no_verdict')
  }
})

test('fail closed: an inconclusive primary-alone shard or a crashed orchestrator defers, never refuses', () => {
  const lost = {
    kind: 'inconclusive',
    fault: 'no_verdict',
    detail: 'pre-enqueue fanout missing primary check',
  }
  const deferred = fanout(standIn(lost)).r
  assert.deepEqual(deferred, lost)
  const crashed = fanout(standIn({ kind: 'conclusive', value: fanned(pass(1)) }, 1)).r
  assert.ok(crashed?.kind === 'inconclusive' && /exited 1/.test(crashed.detail))
})

type Peer = { name: string; host: string }
const pool: Peer[] = [
  { name: 'p1', host: 'p1.invalid' },
  { name: 'p2', host: 'p2.invalid' },
  { name: 'p3', host: 'p3.invalid' },
]
const checksPass = (): ShardResult =>
  conclusive<PreEnqueueResult>({
    ok: true,
    tsc: 'ok',
    ran: [],
    selected: 0,
    deferredBuild: 0,
    selection: 'sharded',
    elapsedMs: 0,
  })
const lost = (detail: string) => inconclusive('crash', detail) as ShardResult

/** Seams that place on the first candidate and answer each run from `answers` in order. */
function seams(job: RetryJob, answers: ShardResult[], pick?: (c: Peer[]) => RetryPick) {
  const runs: { node: string; job: RetryJob }[] = []
  const picks: { candidates: string[]; label: string }[] = []
  const lines: string[] = []
  const o: ShardRetry<Peer> = {
    shard: job === 'checks' ? 1 : 3,
    job,
    pool,
    cancelled: () => false,
    pick: async (candidates, label) => {
      picks.push({ candidates: candidates.map(c => c.name), label })
      return (
        pick?.(candidates) ?? {
          action: 'place',
          node: candidates[0].name,
          host: candidates[0].host,
          leaseId: `lease-${candidates[0].name}`,
        }
      )
    },
    run: async (placement: RetryPlacement, ran: RetryJob) => {
      runs.push({ node: placement.node, job: ran })
      const next = answers.shift()
      assert.ok(next, 'no more runs expected')
      return next
    },
    say: l => void lines.push(l),
  }
  return { o, runs, picks, lines }
}

test('an inconclusive checks shard is retried once cross-node in the checks role; a pass is the verdict', async () => {
  const s = seams('checks', [checksPass()])
  const r = await retryShard(primary, lost('node lost'), s.o)
  assert.deepEqual(r, checksPass())
  assert.deepEqual(s.runs, [{ node: 'p1', job: 'checks' }])
  assert.deepEqual(s.picks, [{ candidates: ['p1', 'p2', 'p3'], label: 'shard 1 checks' }])
  assert.match(s.lines.join('\n'), /pre-enqueue retry shard 1 checks attempt 1\/1 on p1: node lost/)
})

test('a second inconclusive checks run defers: exactly one retry, its result returned', async () => {
  const s = seams('checks', [lost('second loss')])
  const r = await retryShard(primary, lost('first loss'), s.o)
  assert.deepEqual(r, lost('second loss'))
  assert.equal(s.runs.length, 1)
})

test('a conclusive checks failure from the retry is returned (the coordinator refuses on it)', async () => {
  const failure = conclusive<PreEnqueueResult>({
    ok: false,
    reason: 'tsc',
    detail: 'TS2322',
    failedFiles: [],
    firstError: 'TS2322',
    selected: 0,
    deferredBuild: 0,
    selection: 'sharded',
    elapsedMs: 0,
  })
  const s = seams('checks', [failure])
  assert.deepEqual(await retryShard(primary, lost('node lost'), s.o), failure)
})

test('test shards keep two retries over distinct nodes, handed files passed through', async () => {
  const files = ['tests/a.test.ts']
  const s = seams(files, [lost('again'), lost('third')])
  const r = await retryShard({ node: 'p1', host: 'p1.invalid' }, lost('first'), s.o)
  assert.deepEqual(r, lost('third'))
  assert.deepEqual(s.runs, [
    { node: 'p2', job: files },
    { node: 'p3', job: files },
  ])
  assert.deepEqual(
    s.picks.map(p => p.candidates),
    [['p2', 'p3'], ['p3']],
  )
  assert.equal(s.picks[0].label, 'shard 3')
})

test('no retry: a conclusive result, a stranded fault, a refused pick, or a cancelled dispatch', async () => {
  const pass = seams('checks', [])
  assert.deepEqual(await retryShard(primary, checksPass(), pass.o), checksPass())
  const stranded = inconclusive('stranded', 'stranded') as ShardResult
  const s1 = seams('checks', [])
  assert.deepEqual(await retryShard(primary, stranded, s1.o), stranded)
  const refused = seams('checks', [], () => ({ action: 'refuse', reason: 'role' }))
  assert.deepEqual(await retryShard(primary, lost('x'), refused.o), lost('x'))
  assert.match(refused.lines.join('\n'), /shard 1 checks: no retry node \(refuse: role\)/)
  const off = seams('checks', [])
  assert.deepEqual(
    await retryShard(primary, lost('x'), { ...off.o, cancelled: () => true }),
    lost('x'),
  )
  for (const s of [pass, s1, refused, off]) assert.equal(s.runs.length, 0)
})
