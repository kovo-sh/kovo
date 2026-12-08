/**
 * Code Auditor reasoning-pool ceilings: the reasoning-pool governor (distinct-pool binding, workload-scaled turns /
 * shard (24 standard), <= 20% run USD, clean tactical fallback). Hermetic, < 5s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import {
  bindCodeAuditorReasoningPool,
  REASONING_POOL_BOUND_EVENT,
  REASONING_POOL_TRUNCATED_EVENT,
  resolveDistinctReasoningPool,
  type ReasoningTruncation,
} from '../src/server/engine/swarm-impact-rank.ts'
import {
  CODE_AUDITOR_REASONING_SHARD_TURN_BUDGET,
  CODE_AUDITOR_REASONING_USD_FRACTION,
  resolveCodeAuditorReasoningShardTurnCap,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'

/** A standard 15m run. */
const STANDARD_RUN_MS = 15 * 60_000

describe('Code Auditor reasoning pool', () => {
  const profile = (id: string, roleAffinity: ResolvedModelProfile['roleAffinity'], priority = 1) =>
    ({ id, enabled: true, roleAffinity, priority }) as ResolvedModelProfile

  it('binds only distinct enabled reasoning profiles (empty => clean tactical fallback)', () => {
    const flash = profile('flash', 'tactical')
    const pro = profile('pro', 'reasoning', 2)
    const off = { ...profile('off', 'reasoning'), enabled: false } as ResolvedModelProfile
    assert.deepEqual(
      resolveDistinctReasoningPool([flash, pro, off], [flash]).map(p => p.id),
      ['pro'],
    )
    assert.deepEqual(resolveDistinctReasoningPool([flash], [flash]), [])
    assert.deepEqual(
      resolveDistinctReasoningPool([pro], [pro]),
      [],
      'a reasoning profile already serving tactical is not distinct',
    )
  })

  const harness = (
    bound: boolean,
    budgetUsd: number | null = 10,
    runDurationMs = STANDARD_RUN_MS,
  ) => {
    const metrics = { costUsd: 0 }
    const profiles = [
      profile('flash', 'tactical'),
      ...(bound ? [profile('pro', 'reasoning', 2)] : []),
    ]
    const { pool, reasoningGov: gov } = bindCodeAuditorReasoningPool(
      profiles,
      { budgetUsd: budgetUsd ?? undefined },
      runDurationMs,
      metrics,
      resolveProfilePoolForRole,
    )
    assert.deepEqual(
      pool.map(p => p.id),
      ['flash'],
      'hunters stay on the tactical pool',
    )
    assert.deepEqual(
      gov.driverDeps.reasoningPool?.map(p => p.id),
      bound ? ['pro'] : undefined,
    )
    const events: Array<[string, Record<string, unknown>]> = []
    const roles: string[] = []
    let cost = 0
    const driver = gov.wrap(
      (kind, _message, detail) => events.push([kind, detail]),
      async (req: {
        readonly branchId: string
        readonly role?: 'tactical' | 'reasoning'
        readonly shardOps?: number
      }) => {
        roles.push(req.role ?? 'tactical')
        metrics.costUsd += cost
        return req.role
      },
    )
    const drive = (
      branchId: string,
      role: 'tactical' | 'reasoning',
      usd = 0,
      shardOps?: number,
    ) => {
      cost = usd
      return driver({ branchId, role, ...(shardOps !== undefined ? { shardOps } : {}) })
    }
    const truncations = () =>
      events
        .filter(([k]) => k === REASONING_POOL_TRUNCATED_EVENT)
        .map(([, d]) => d as unknown as ReasoningTruncation)
    return { gov, events, truncations, roles, drive, metrics }
  }

  it('resolves 24 shard turns on a standard 15m run and scales with shard size x run window to the finite max', () => {
    assert.deepEqual(
      { ...CODE_AUDITOR_REASONING_SHARD_TURN_BUDGET },
      { min: 12, defaultTurns: 24, max: 60, opsPerTurn: 10, standardRunMs: STANDARD_RUN_MS },
    )
    assert.ok(Object.isFrozen(CODE_AUDITOR_REASONING_SHARD_TURN_BUDGET))
    const cap = (shardOps?: number, runDurationMs?: number) =>
      resolveCodeAuditorReasoningShardTurnCap({
        ...(shardOps !== undefined ? { shardOps } : {}),
        ...(runDurationMs !== undefined ? { runDurationMs } : {}),
      })
    assert.deepEqual(cap(), { cap: 24, scaled: 24, clampedBy: null })
    assert.deepEqual(cap(160, STANDARD_RUN_MS), { cap: 24, scaled: 24, clampedBy: null })
    assert.deepEqual(
      [240, 360, 480].map(ops => cap(ops, STANDARD_RUN_MS).cap),
      [24, 36, 48],
      'larger shards earn more reasoning turns',
    )
    assert.equal(cap(240, 2 * STANDARD_RUN_MS).cap, 48, 'a 30m run doubles the shard window')
    assert.deepEqual(cap(5000, 4 * STANDARD_RUN_MS), { cap: 60, scaled: 2000, clampedBy: 'max' })
    assert.deepEqual(cap(100, 5 * 60_000), { cap: 12, scaled: 8, clampedBy: 'min' })
    assert.equal(cap(Number.NaN, Number.POSITIVE_INFINITY).cap, 24, 'non-finite inputs => default')
  })

  it('a mission carries its size into the governor; a larger mission keeps the reasoning pool longer', async () => {
    const h = harness(true, null)
    for (let i = 0; i < 70; i += 1) {
      await h.drive('code-auditor-small', 'reasoning', 0, 300)
      await h.drive('code-auditor-large', 'reasoning', 0, 600)
    }
    const t = h.truncations()
    assert.deepEqual(
      t.map(x => [
        x.shardId,
        x.reason,
        x.maxTurnsPerShard,
        x.shardOps,
        x.capScaled,
        x.capClampedBy,
      ]),
      [
        ['code-auditor-small', 'turn_cap', 30, 300, 30, null],
        ['code-auditor-large', 'turn_cap', 60, 600, 60, null],
      ],
    )
    assert.equal(h.gov.reasoningTurns, 90)
  })

  it('reports a max-clamped shard cap on its truncation event', async () => {
    const h = harness(true, null, 2 * STANDARD_RUN_MS)
    for (let i = 0; i < 61; i += 1) await h.drive('code-auditor-1', 'reasoning', 0, 900)
    assert.deepEqual(
      h.truncations().map(x => [x.maxTurnsPerShard, x.capScaled, x.capClampedBy]),
      [[60, 180, 'max']],
    )
  })

  it('caps each shard at 24 reasoning turns on a standard run, then demotes to the tactical pool (reported once)', async () => {
    const h = harness(true, null)
    for (let i = 0; i < 30; i += 1) await h.drive('code-auditor-1', 'reasoning')
    await h.drive('code-auditor-2', 'reasoning')
    assert.equal(h.roles.filter(r => r === 'reasoning').length, 25)
    assert.deepEqual(h.roles.slice(24, 30), Array(6).fill('tactical'))
    assert.equal(h.truncations().length, 1)
    assert.equal(h.truncations()[0]!.reason, 'turn_cap')
    assert.equal(h.truncations()[0]!.shardId, 'code-auditor-1')
    assert.equal(h.gov.demotedTurns, 6)
  })

  it('demotes every shard once reasoning spend reaches 20% of the run USD budget; hunters are never governed', async () => {
    assert.equal(CODE_AUDITOR_REASONING_USD_FRACTION, 0.2)
    const h = harness(true, 10)
    assert.equal(h.gov.usdCeiling, 2)
    await h.drive('hunter-1', 'tactical', 5)
    assert.equal(
      h.gov.reasoningSpendUsd(),
      0,
      'tactical spend outside a reasoning turn is not attributed',
    )
    await h.drive('code-auditor-1', 'reasoning', 1.5)
    await h.drive('code-auditor-2', 'reasoning', 0.6)
    assert.ok(h.gov.reasoningSpendUsd() >= 2)
    assert.equal(await h.drive('code-auditor-1', 'reasoning'), 'tactical')
    assert.equal(await h.drive('code-auditor-2', 'reasoning'), 'tactical')
    assert.deepEqual(
      h.truncations().map(t => [t.shardId, t.reason]),
      [
        ['code-auditor-1', 'usd_fraction'],
        ['code-auditor-2', 'usd_fraction'],
      ],
    )
  })

  it('unbound: every turn passes through untouched (the live driver falls back to the tactical pool)', async () => {
    const h = harness(false)
    for (let i = 0; i < 30; i += 1) await h.drive('code-auditor-1', 'reasoning', 1)
    assert.ok(
      h.roles.every(r => r === 'reasoning'),
      'request role kept; no reasoningPool is wired',
    )
    assert.equal(h.truncations().length, 0)
    assert.equal(h.gov.reasoningTurns, 0)
    const bound = h.events.filter(([k]) => k === REASONING_POOL_BOUND_EVENT)
    assert.equal(bound.length, 1, 'the fallback is reported once')
    assert.equal(bound[0]![1].bound, false)
  })

  it('bound: the binding is reported once, on the first Code Auditor turn only', async () => {
    const h = harness(true, 10)
    await h.drive('hunter-1', 'tactical')
    assert.equal(h.events.length, 0, 'hunter turns never report or consume the reasoning pool')
    await h.drive('code-auditor-1', 'reasoning')
    await h.drive('code-auditor-2', 'reasoning')
    const bound = h.events.filter(([k]) => k === REASONING_POOL_BOUND_EVENT)
    assert.equal(bound.length, 1)
    assert.deepEqual(
      { ...bound[0]![1] },
      {
        bound: true,
        reasoningProfiles: 1,
        tacticalProfiles: 1,
        usdCeiling: 2,
        maxTurnsPerShard: 24,
      },
    )
  })

  it('a failed reasoning turn still settles its in-flight spend window', async () => {
    const h = harness(true, 10)
    await assert.rejects(
      h.gov.drive({ branchId: 'code-auditor-1', role: 'reasoning' }, async () => {
        h.metrics.costUsd += 3
        throw new Error('provider down')
      }),
    )
    assert.equal(h.gov.reasoningSpendUsd(), 3)
    h.metrics.costUsd += 4
    assert.equal(h.gov.reasoningSpendUsd(), 3, 'no window left open')
  })
})
