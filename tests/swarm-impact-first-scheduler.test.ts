/**
 * Code Auditor reasoning-pool ceiling: the live seam's direct `reasoningPool` binding (`bindReasoningPoolTurnDriver`:
 * distinct-pool binding, run-constant per-conversation admission under <= 20% run USD, refusal past the ceiling,
 * reported `reasoning_pool_unbound` tactical fallback). Hermetic, < 5s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  bindReasoningPoolTurnDriver,
  REASONING_POOL_BOUND_EVENT,
  REASONING_POOL_TRUNCATED_EVENT,
  REASONING_POOL_UNBOUND_EVENT,
  resolveDistinctReasoningPool,
  type ReasoningTurnDriverDeps,
} from '../src/server/engine/live-adapters.ts'
import { CODE_AUDITOR_REASONING_USD_FRACTION } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'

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

  const harness = (bound: boolean, budgetUsd: number | null = 10) => {
    const metrics = { costUsd: 0 }
    const profiles = [
      profile('flash', 'tactical'),
      ...(bound ? [profile('pro', 'reasoning', 2)] : []),
    ]
    const events: Array<[string, Record<string, unknown>]> = []
    const roles: string[] = []
    const served: ReasoningTurnDriverDeps[] = []
    let cost = 0
    let fail = false
    const {
      pool,
      reasoningPool,
      turnDriver: driver,
    } = bindReasoningPoolTurnDriver(
      profiles,
      { budgetUsd: budgetUsd ?? undefined },
      metrics,
      (kind, _message, detail) => events.push([kind, detail]),
      deps => {
        served.push(deps)
        return async (req: Option7TurnRequest) => {
          roles.push(Object.hasOwn(req, 'role') ? req.role! : 'none')
          metrics.costUsd += cost
          if (fail) {
            fail = false
            throw new Error('provider down')
          }
          return [{ tool: 'final_answer', text: 'ok' }] as never
        }
      },
    )
    assert.deepEqual(
      pool.map(p => p.id),
      ['flash'],
      'hunters stay on the tactical pool',
    )
    assert.deepEqual(
      reasoningPool.map(p => p.id),
      bound ? ['pro'] : [],
    )
    assert.deepEqual(
      served.map(d => [d.pool.map(p => p.id), d.reasoningPool?.map(p => p.id)]),
      [[['flash'], bound ? ['pro'] : undefined]],
      'the reasoning pool reaches the driver only through the binding',
    )
    const drive = (branchId: string, role: 'reasoning' | null, usd = 0, turn = 0) => {
      cost = usd
      return driver({
        asset: { assetId: 'coding-swarm' } as never,
        branchId,
        turn,
        messages: [],
        toolNames: [],
        ...(role ? { role } : {}),
      })
    }
    const truncations = () =>
      events.filter(([k]) => k === REASONING_POOL_TRUNCATED_EVENT).map(([, d]) => d)
    const failNext = () => (fail = true)
    return { events, truncations, roles, drive, metrics, failNext }
  }

  it('admits a reasoning conversation once and serves every one of its turns on the reasoning pool', async () => {
    const h = harness(true, null)
    for (let turn = 0; turn < 80; turn += 1) await h.drive('auditor-1', 'reasoning', 0, turn)
    assert.ok(
      h.roles.every(r => r === 'reasoning'),
      'no per-turn demotion',
    )
    assert.equal(h.truncations().length, 0)
  })

  it('denies a conversation admitted after the 20% USD ceiling for its whole life; refuses admitted ones', async () => {
    assert.equal(CODE_AUDITOR_REASONING_USD_FRACTION, 0.2)
    const h = harness(true, 10)
    await h.drive('hunter-1', null, 5)
    await h.drive('auditor-1', 'reasoning', 1.5, 0)
    assert.equal(h.events[0]![1].usdCeiling, 2)
    await h.drive('auditor-2', 'reasoning', 0.5, 0)
    assert.deepEqual(
      await h.drive('auditor-1', 'reasoning', 0, 1),
      [],
      'admitted conversation refused at the ceiling',
    )
    assert.deepEqual(await h.drive('auditor-1', 'reasoning', 0, 2), [])
    for (let turn = 0; turn < 3; turn += 1) await h.drive('auditor-3', 'reasoning', 0, turn)
    assert.deepEqual(h.roles, ['none', 'reasoning', 'reasoning', 'none', 'none', 'none'])
    assert.deepEqual(
      h
        .truncations()
        .map(t => [t.conversationId, t.outcome, t.turn, t.usdCeiling, t.reasoningSpendUsd]),
      [
        ['auditor-1', 'refused_at_ceiling', 1, 2, 2],
        ['auditor-3', 'denied_at_admission', 0, 2, 2],
      ],
      'each conversation reported once',
    )
  })

  it('unbound: the role is dropped on every turn (the default tactical request) and reasoning_pool_unbound is reported once', async () => {
    const h = harness(false)
    for (let turn = 0; turn < 30; turn += 1) await h.drive('auditor-1', 'reasoning', 1, turn)
    assert.ok(h.roles.every(r => r === 'none'))
    assert.equal(h.truncations().length, 0)
    assert.deepEqual(
      h.events.map(([k, d]) => [k, { ...d }]),
      [
        [
          REASONING_POOL_UNBOUND_EVENT,
          { reasoningProfiles: 0, tacticalProfiles: 1, usdCeiling: 2 },
        ],
      ],
    )
  })

  it('bound: the binding is reported once, on the first reasoning turn only', async () => {
    const h = harness(true, 10)
    await h.drive('hunter-1', null)
    assert.equal(h.events.length, 0, 'default turns never report or consume the reasoning pool')
    await h.drive('auditor-1', 'reasoning')
    await h.drive('auditor-2', 'reasoning')
    const bound = h.events.filter(([k]) => k === REASONING_POOL_BOUND_EVENT)
    assert.equal(bound.length, 1)
    assert.deepEqual(
      { ...bound[0]![1] },
      { reasoningProfiles: 1, tacticalProfiles: 1, usdCeiling: 2 },
    )
  })

  it('a failed reasoning turn still settles its in-flight spend window', async () => {
    const h = harness(true, 10)
    h.failNext()
    await assert.rejects(h.drive('auditor-1', 'reasoning', 3))
    await h.drive('auditor-2', 'reasoning', 0)
    h.metrics.costUsd += 4
    await h.drive('auditor-3', 'reasoning', 0)
    assert.deepEqual(
      h.truncations().map(t => [t.conversationId, t.outcome, t.reasoningSpendUsd]),
      [
        ['auditor-2', 'denied_at_admission', 3],
        ['auditor-3', 'denied_at_admission', 3],
      ],
      'the failed turn settled its $3 window and left none open',
    )
  })
})
