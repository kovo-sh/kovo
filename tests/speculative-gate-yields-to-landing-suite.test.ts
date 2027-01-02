/**
 * A landing's Docker suite that waits for a worker (`critical` `merge-train-check` on the admission board) gets it before
 * the next batch's speculative gate, by every way a gate takes a node: the single-node pick, the headless rescue, a
 * sharded gate's start and late join, and the gate's plan run. The landing gate and the
 * speculative gate of a critical ticket take the same nodes past that waiter.
 * Real processes over a fixed pool, a temp lease ledger and a temp board; no ssh.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { GatePriorityLane } from '../scripts/lib/gate-priority-lane.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { fileBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const url = (path: string) => JSON.stringify(pathToFileURL(join(ROOT, path)).href)
const NODES = ['kovo-test-a', 'kovo-test-b', 'kovo-test-c']
const [A, B, C] = NODES as [string, string, string]

interface Taken {
  readonly single: string
  readonly demand: unknown
  readonly rescue: string
  readonly plan: string
  readonly cause: string | null
  readonly start: readonly string[]
  readonly unplaced: readonly string[]
  readonly late: string | null
  /** A node the gate holds idle is still its own to use. */
  readonly again: boolean
}

/** What a gate of `lane` takes by each way while a suite waits on `waitsOn` ([]: none waits). */
async function taken(t: TestContext, lane: GatePriorityLane, waitsOn: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'spec-gate-yield-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    // Every state location, the worker-health ledger included: each case's fake ssh failures count for that case alone.
    ...suiteStateEnv(state),
    ...{ HOME: dir, KOVO_TMPDIR: join(dir, 'tmp'), KOVO_POOL_OFF: '' },
    KOVO_POOL_LEASES_PATH: join(state, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(state, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, ...NODES] }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture(Object.fromEntries(NODES.map(n => [n, IDLE_PROBE]))),
    KOVO_SSH_BIN: '/bin/false',
    KOVO_JOB_PRIORITY: 'low', // an inherited lane decides nothing for a gate
  }
  delete env.NODE_TEST_CONTEXT
  if (waitsOn.length > 0) {
    const suite = { owner: 'suite', pid: process.pid, job: 'merge-train-check' }
    const waiter = { ...suite, priority: 'critical', since: Date.now(), nodes: waitsOn }
    fileBoard(join(state, 'pool-admission-waiters')).put('suite', waiter)
  }
  const program = `
    const gate = await import(${url('scripts/lib/merge-batch-default-gate.mts')})
    const sharded = await import(${url('scripts/lib/remote-sharded-gate.mts')})
    const { readLeaseSnapshot } = await import(${url('scripts/lib/pool-leases.mjs')})
    const priorityLane = ${JSON.stringify(lane)}
    const free = d => (gate.releasePoolLease(d.leaseId), d.node || d.reason)
    const single = free(await gate.pickPoolHost({ priorityLane }))
    const demand = readLeaseSnapshot().gateDemand
    const rescue = free(await gate.placeHeadlessRescue({ priorityLane }))
    const plan = await sharded.runOnPoolTip({ repo: ${JSON.stringify(dir)}, tipSha: '1'.repeat(40),
      baseSha: '2'.repeat(40), baseRef: 'main', cmd: 'true', label: 'plan', timeoutMs: 20_000,
      logPath: ${JSON.stringify(join(dir, 'plan.log'))}, priorityLane })
    const deps = sharded.defaultShardedGateDeps(undefined, priorityLane)
    const start = await deps.placeNodes('graph', 3, [])
    const late = await deps.attachNode(start.nodes, () => true)
    const idle = start.nodes.slice(0, 1)
    const again = await deps.idleNode(start.nodes.slice(1), idle, () => true)
    console.log(JSON.stringify({ single, demand, rescue, plan: plan.kind, cause: plan.cause ?? null,
      start: start.nodes.map(n => n.name).sort(), unplaced: [...start.unplaced].sort(),
      late: late.node?.name ?? null, again: again.kind === 'calm' && again.node === idle[0] }))
    process.exit(0)`
  const r = await spawnAsync(t, process.execPath, ['--input-type=module', '-e', program], {
    ...{ cwd: ROOT, env, signal: t.signal },
  })
  const line = r.stdout.trim().split('\n').pop() ?? ''
  assert.ok(line.startsWith('{'), r.stderr)
  return { ...(JSON.parse(line) as Taken), stderr: r.stderr }
}

test('a speculative gate takes no worker a landing suite waits for', async t => {
  const got = await taken(t, 'speculative', NODES)
  assert.equal(got.single, 'priority_yield')
  assert.equal(got.demand, null, 'a gate that yields holds nobody else back')
  assert.ok(!NODES.includes(got.rescue), `rescued on ${got.rescue}`)
  assert.deepEqual([got.plan, got.cause], ['unplaced', 'capacity'], 'its plan waits for shard 1')
  assert.deepEqual([got.start, got.late], [[], null])
  assert.deepEqual(got.unplaced, NODES, 'they stay slots for a later probe')
  assert.match(
    got.stderr,
    /POOL_PRIORITY_YIELD job=merge-gate lane=speculative .*behind=merge-train-check:critical/,
  )
})

test('it takes the workers the suite cannot use, and keeps one it already holds', async t => {
  const got = await taken(t, 'speculative', [A])
  assert.ok([B, C].includes(got.single), got.single)
  assert.ok([B, C].includes(got.rescue), got.rescue)
  assert.deepEqual([got.start, got.late, got.again], [[B, C], null, true])
})

for (const [who, lane] of [
  ['a landing gate', 'landing'],
  ["a critical ticket's speculative gate", 'speculative_critical'],
] as const)
  test(`${who} takes every worker past the same waiter`, async t => {
    const got = await taken(t, lane, NODES)
    assert.ok(NODES.includes(got.single), got.single)
    assert.ok(NODES.includes(got.rescue), got.rescue)
    assert.deepEqual([got.plan, got.start], ['ran', NODES])
  })

test('a speculative gate takes every worker while no suite waits', async t => {
  const got = await taken(t, 'speculative', [])
  assert.ok(NODES.includes(got.single), got.single)
  assert.deepEqual([got.plan, got.start], ['ran', NODES])
})
