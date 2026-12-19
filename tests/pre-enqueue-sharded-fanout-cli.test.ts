/**
 * Real-process E2E of the pre-enqueue fanout CLI (`node scripts/lib/pre-enqueue-sharded.mts pre-enqueue-fanout`) and
 * of `tryPreEnqueueFanout`, the coordinator that spawns it and decides which fanout results the merge train accepts.
 *
 * - The real CLI is spawned for its argv/stdin contract and its single-node exit (no fanout started).
 * - The acceptance gate is driven through a real child process standing in for the fanout CLI (its stdout is the
 *   orchestrator's wire output), pinning the primary-alone start: a started fanout with `sharded=1` is a verdict,
 *   while `sharded=0`, an incomplete exact cover, a non-zero exit, or an inconclusive primary-alone shard defer.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { tryPreEnqueueFanout } from '../scripts/lib/pre-enqueue-sharded.mts'

const CLI = fileURLToPath(new URL('../scripts/lib/pre-enqueue-sharded.mts', import.meta.url))
const REPO = fileURLToPath(new URL('..', import.meta.url))
const SHA = (c: string) => c.repeat(40)
const FILES = ['tests/a.test.ts', 'tests/b.test.ts']
const PHASES = { plan: 0, setup: 0, tsc: 5, static: 3, tests: 7 }
const primary = { node: 'primary', host: 'primary.invalid' }
const range = { repo: REPO, main: SHA('a'), tip: SHA('b'), merged: SHA('c'), primary }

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
