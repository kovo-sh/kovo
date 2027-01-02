/**
 * Synth-LLM turn-seam locks over the REAL `/v1/responses` SSE provider path (live `createV9TurnDriver`):
 *
 *   B2 (sibling liveness): a healthy sibling that is actively slow-dripping SSE frames is never preempted when another
 *      turn on the same profile trips a first-event stall (`attempt.live` flips on the first SUBSTANTIVE upstream frame,
 *      before the sanitized stream's end-of-turn buffering; `response.created` / keepalives never count).
 *   B1 (E3 truncated JSON): an L2 `response.incomplete` truncated tool-argument stream reaches the host action with the
 *      provider's `argumentsError` repair hint (never silent `{}` args).
 */
import assert from 'node:assert/strict'
import test, { after } from 'node:test'
import type { SynthPolicy } from '../../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import type { Option7TurnRequest } from '../../src/server/engine/engine-contracts.ts'
import { createSynthTurnDriver } from '../helpers/synth-turn-driver.ts'
import { withEnv } from '../helpers/with-env.ts'
import { servedBy } from '../helpers/served-turn.ts'

const env = withEnv({
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_OFFLINE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

const COMPLETE = { name: 'complete', arguments: { summary: 'settled' } }

function turnReq(assetId: string): Option7TurnRequest {
  return {
    asset: { assetId, title: assetId, score: 50, routes: [], invariants: [], signals: [] } as never,
    branchId: `b_${assetId}`,
    turn: 1,
    toolNames: ['http_send', 'complete'],
    messages: [
      { role: 'system', content: 'Verify.' },
      { role: 'user', content: 'Go.' },
    ],
  }
}

test('B2: slow-drip siblings stream to completion while a sibling stalls on the same profile (zero false preemptions)', async () => {
  const stallAttempts = { n: 0 }
  const policy: SynthPolicy = {
    id: 'scripted',
    plan(view) {
      if (view.sessionKey.includes('asset_stall') && ++stallAttempts.n === 1) {
        return {
          kind: 'tool_calls',
          calls: [COMPLETE],
          label: 'stall',
          faults: { http: { kind: 'ttfb_stall', ms: 5_000 } },
        }
      }
      if (view.sessionKey.includes('asset_drip')) {
        return {
          kind: 'tool_calls',
          calls: [COMPLETE],
          label: 'drip',
          faults: { sse: { kind: 'idle_stall', ms: 1_600 } },
        }
      }
      return { kind: 'tool_calls', calls: [COMPLETE], label: 'healthy' }
    },
  }
  const server = await createSynthLlmServer()
  try {
    server.registerSession('shared', { policy, seed: 2 })
    const { driver, events } = createSynthTurnDriver({
      runId: 'run_synth_b2_sibling_liveness',
      server,
      sessions: [{ sid: 'shared' }],
      // The stall trip must land inside the drips' idle window with margin for event-loop starvation on a loaded
      // gate host (a >trip-ms stall runs the trip timer before the poll phase delivers the drips' first frames).
      turnTimeouts: { firstEventTimeoutMs: 800, idleTimeoutMs: 2_500, totalTimeoutMs: 5_000 },
    })
    const drips = ['asset_drip_1', 'asset_drip_2', 'asset_drip_3']
    const started = Date.now()
    const [stall, ...dripResults] = await Promise.all([
      servedBy(driver(turnReq('asset_stall'))),
      ...drips.map(id => servedBy(driver(turnReq(id)))),
    ])
    const failovers = events('v9.option7.provider_failover')
    const stallTripped = failovers.some(
      e => e.detail?.assetId === 'asset_stall' && e.detail.failureKind === 'stall_timeout',
    )
    const falsePreemptions = failovers.filter(
      e =>
        String(e.detail?.assetId).startsWith('asset_drip') &&
        e.detail?.preemptedBySiblingStall === true,
    ).length
    const liveSiblingStreamsCompletedUnderStall = dripResults.filter(
      (actions, i) =>
        actions[0]?.tool === 'complete' && !failovers.some(e => e.detail?.assetId === drips[i]),
    ).length
    const diag = JSON.stringify({
      falsePreemptions,
      liveSiblingStreamsCompletedUnderStall,
      failovers: failovers.map(e => e.detail),
      ms: Date.now() - started,
    })
    assert.ok(stallTripped, `the stalled sibling must trip a first-event stall: ${diag}`)
    assert.equal(stall[0]?.tool, 'complete', `the stalled turn fails over and settles: ${diag}`)
    assert.equal(falsePreemptions, 0, `an actively streaming sibling is never preempted: ${diag}`)
    assert.ok(liveSiblingStreamsCompletedUnderStall > 0, diag)
    assert.equal(liveSiblingStreamsCompletedUnderStall, drips.length, diag)
    assert.ok(server.getTelemetry('shared').sseStreamsCompleted >= drips.length + 1, diag)
  } finally {
    await server.close()
  }
})

test('B1: an L2 truncated-JSON SSE fault (E3) surfaces as a structured argumentsError on the action', async () => {
  const server = await createSynthLlmServer()
  try {
    const call = {
      name: 'http_send',
      arguments: {
        principalId: 'org-a:member',
        origin: 'http://127.0.0.1:4591',
        method: 'GET',
        path: '/api/orders/1',
      },
    }
    server.registerSession('e3', {
      seed: 1,
      policy: {
        id: 'scripted',
        plan: () => ({
          kind: 'tool_calls',
          calls: [call],
          label: 'e3',
          faults: { sse: { kind: 'incomplete_truncated' } },
        }),
      },
    })
    const { driver } = createSynthTurnDriver({
      runId: 'run_synth_b1_truncated_args',
      server,
      sessions: [{ sid: 'e3' }],
    })
    const actions = await servedBy(driver(turnReq('asset_e3')))
    assert.equal(actions.length, 1)
    assert.equal(actions[0]!.tool, 'http_send')
    const argumentsError: unknown = Reflect.get(actions[0]!, 'argumentsError')
    assert.equal(
      typeof argumentsError,
      'string',
      'truncated args carry the provider repair hint, never silent {}',
    )
    assert.ok(String(argumentsError).length > 0)
    assert.equal(server.getTelemetry('e3').faultsByKind['sse:incomplete_truncated'], 1)
  } finally {
    await server.close()
  }
})
