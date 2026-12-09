/**
 * Async concurrent pre-swarm streaming + `--no-llm` seam parity.
 *
 * Class-level guards (hermetic fake drivers / loopback-free broker, < 5s):
 *   - the pre-swarm stream buffers confirmed outcomes until a subscriber attaches;
 *   - `startAsyncPreSwarmStream` returns before the shared stage completes, honours the registered wall-clock fraction
 *     with truncation telemetry, and the stage it runs reports the same probe/anomaly shape as the `--no-llm` stage.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  PRE_SWARM_MAX_WALLCLOCK_FRACTION,
  PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON,
  resolvePreSwarmWallclockCeiling,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { openRunSession, runRunSession } from '../src/server/orchestration/run-session.ts'
import {
  PreSwarmStream,
  startAsyncPreSwarmStream,
} from '../src/server/orchestration/run-session-pre-swarm.ts'
import {
  createLlmTurnSource,
  createNullTurnSource,
} from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://async-preswarm.example.test'

describe('pre-swarm stream channel', () => {
  it('buffers confirmed outcomes until the engine subscribes', () => {
    const channel = new PreSwarmStream({}, 0)
    const outcome = { oracleId: 'tenancy_canary' } as never
    channel.confirm({ outcome, findingId: 'f1' })
    const seen: (string | null)[] = []
    const stop = channel.subscribeConfirmed(c => void seen.push(c.findingId))
    channel.confirm({ outcome, findingId: 'f2' })
    stop()
    assert.deepEqual(seen, ['f1', 'f2'])
  })
})

describe('registered pre-swarm wall-clock fraction', () => {
  it('scales with the remaining run window and is unbounded only for an unbounded window', () => {
    assert.equal(PRE_SWARM_MAX_WALLCLOCK_FRACTION, 0.2)
    assert.deepEqual(resolvePreSwarmWallclockCeiling(900_000), {
      ceilingMs: 180_000,
      windowMs: 900_000,
    })
    assert.equal(resolvePreSwarmWallclockCeiling(-5).ceilingMs, 0)
    assert.equal(
      resolvePreSwarmWallclockCeiling(Number.POSITIVE_INFINITY).ceilingMs,
      Number.POSITIVE_INFINITY,
    )
  })
})

describe('session: startAsyncPreSwarmStream vs the --no-llm stage', () => {
  it('returns before the shared stage completes, truncates at the ceiling, and keeps --no-llm parity', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-async-preswarm-'))
    const storage = new Store(dir)
    const { runId } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [ORIGIN],
      tier: 2,
      budgetRequests: 5_000,
      personas: [
        {
          handle: 'owner-a',
          roleLabel: 'org-a owner',
          authKind: 'bearer',
          secret: `tok_a_${randomUUID()}`,
        },
        {
          handle: 'member-b',
          roleLabel: 'org-b member',
          authKind: 'bearer',
          secret: `tok_b_${randomUUID()}`,
        },
      ],
    })
    for (const [method, pathTemplate] of [
      ['GET', '/api/notes'],
      ['GET', '/api/notes/:id'],
      ['PATCH', '/api/notes/:id'],
      ['POST', '/api/notes'],
    ] as const)
      storage.upsertEndpoint({ runId, origin: ORIGIN, method, pathTemplate, source: 'openapi' })
    storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
    t.after(() => {
      disposeRunScope(runId)
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const broker = {
      executeHttp: async (req: BrokerHttpRequest) => {
        await new Promise(resolve => setImmediate(resolve))
        return {
          origin: req.origin,
          finalOrigin: req.origin,
          redirectOrigins: [],
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          personaHandle: null,
          status: 404,
          mediaType: 'application/json',
          reqHeaders: {},
          respHeaders: { 'content-type': 'application/json' },
          body: '{"error":"not found"}',
          durationMs: 1,
        }
      },
    }
    const deps: RunComposeDeps = {
      storage,
      broker: broker as never,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    }
    const kinds = () => storage.eventsAfter(runId, 0, 5_000).map(e => e.kind)
    const completedBy = (turnSource: string) =>
      storage
        .eventsAfter(runId, 0, 5_000)
        .filter(e => e.kind === 'autorize.pre_swarm.completed')
        .map(e => e.detail as Record<string, unknown>)
        .find(d => d.turnSource === turnSource)

    // agentic: the stream returns synchronously while the shared stage is still in flight.
    const agentic = openRunSession(
      composeRun(deps, storage.run(runId)),
      storage.run(runId),
      createLlmTurnSource(),
    )
    const executed: RecordedRequestExchange[] = []
    const stream = startAsyncPreSwarmStream(agentic, executed)
    assert.ok(kinds().includes('pre_swarm.async_stream_started'))
    assert.equal(executed.length, 0, 'no probe settled before the stream returned')
    assert.equal(completedBy('llm'), undefined, 'stage not yet completed when the stream returns')
    const out = await stream.settled()
    assert.ok(out?.ok, 'the concurrent stage settles ok')
    assert.notDeepEqual(out.handoff.matrixSweep?.stop, {
      kind: 'aborted',
      reason: PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON,
    })
    const agenticDone = completedBy('llm')
    assert.ok(agenticDone)
    assert.equal(
      agenticDone.fallbackActivated,
      true,
      'the concurrent stage really probed the target',
    )
    assert.ok(
      executed.length > 0,
      'stage exchanges close coverage through the shared executed list',
    )

    // A jumped clock trips the registered wall-clock ceiling with truncation telemetry.
    let calls = 0
    const start = Date.now()
    const jumped = () => (calls++ === 0 ? start : start + 10 * 60_000)
    const truncated = await startAsyncPreSwarmStream(agentic, [], jumped).settled()
    assert.ok(truncated?.ok, 'the truncated stage still settles ok')
    assert.deepEqual(truncated.handoff.matrixSweep?.stop, {
      kind: 'aborted',
      reason: PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON,
    })
    assert.ok(kinds().includes('pre_swarm.wallclock_ceiling_reached'))
    await agentic.dispose()

    // --no-llm: the synchronous sole-driver stage runs unchanged (no async stream) with the same probe shape.
    const before = kinds().filter(k => k === 'pre_swarm.async_stream_started').length
    await runRunSession(
      composeRun(deps, storage.run(runId)),
      storage.run(runId),
      createNullTurnSource(),
    )
    assert.equal(kinds().filter(k => k === 'pre_swarm.async_stream_started').length, before)
    const nullDone = completedBy('null')
    assert.ok(nullDone)
    for (const key of [
      'fallbackActivated',
      'fallbackFramesCaptured',
      'framesConsidered',
      'armsSent',
      'anomaliesFound',
    ])
      assert.equal(agenticDone[key], nullDone[key], `seam parity: ${key}`)
    assert.equal(storage.run(runId).status, 'complete')
  })
})
