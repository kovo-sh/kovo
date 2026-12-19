/**
 * `--no-llm` / agentic verifier unification (DEL-LEGACY-SCOPE-2 -> a), hermetic (< 5s, loopback-free broker):
 *
 *   - `buildV9LiveSeam(session, { kind: 'disabled_no_llm' })` builds the SAME live seam with zero model profiles and binds
 *     no LLM port (no `assertV9ModelConfigured`, no runtime-profile resolution); the strict `live` default still fails
 *     fast with `V9_MODEL_REQUIRED` on the same session.
 *   - `createNullTurnSource` drives the ONE coding-swarm verifier (`runCodingSwarmOnSeam`, `coding-prove` deterministic
 *     floor): `v9.option7.llm_unbound` + `v9.option7.completed` from the production engine, settled through the shared
 *     `RunSession` close — and never the retired `$0` Autorize / matrix-sweep stage.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { buildV9LiveSeam, V9_MODEL_REQUIRED_CODE } from '../src/server/engine/live-adapters.ts'
import { openRunSession, runRunSession } from '../src/server/orchestration/run-session.ts'
import {
  createLlmTurnSource,
  createNullTurnSource,
} from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { brokerQuiesceLeaseMethods } from './helpers/verify-quiesce-custody.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://no-llm-parity.example.test'

/** Loopback-free egress: every probe answers a JSON 404 (the verifier wiring, not a verdict, is under test). */
const broker = {
  ...brokerQuiesceLeaseMethods(),
  // The depth-0 landing seed's explore round releases its round session jar (none minted here).
  releaseRoundSessionJar: () => 0,
  executeHttp: async (req: BrokerHttpRequest) => ({
    origin: req.origin,
    finalOrigin: req.origin,
    redirectOrigins: [],
    method: req.method,
    pathAndQuery: req.pathAndQuery,
    personaHandle: req.persona ?? null,
    status: 404,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: { 'content-type': 'application/json' },
    body: '{"error":"not_found"}',
    durationMs: 1,
  }),
}

async function approvedRun(
  t: TestContext,
): Promise<{ storage: Store; runId: string; deps: RunComposeDeps }> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-no-llm-parity-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 200,
    personas: [
      {
        handle: 'owner-a',
        roleLabel: 'org-a owner',
        authKind: 'bearer',
        secret: `tok_nollm_a_${randomUUID().replace(/-/g, '')}`,
      },
    ],
  })
  storage.upsertEndpoint({
    runId,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/notes/:id',
    source: 'openapi',
  })
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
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
  return { storage, runId, deps }
}

const kindsOf = (storage: Store, runId: string): string[] =>
  storage.eventsAfter(runId, 0).map(e => e.kind)

test('buildV9LiveSeam: disabled_no_llm binds no LLM port with zero profiles; the live default still fails fast', async t => {
  const { storage, runId, deps } = await approvedRun(t)
  const session = openRunSession(
    composeRun(deps, storage.run(runId)),
    storage.run(runId),
    createNullTurnSource(),
  )
  try {
    const seam = buildV9LiveSeam(session, { kind: 'disabled_no_llm' })
    assert.equal(seam.v9Llm ?? null, null, 'disabled_no_llm binds no seam LLM port')
    assert.ok(seam.v9Transport, 'the broker transport is bound exactly as in the live seam')
    assert.ok(seam.swarmRuntime?.factLog, 'the run fact log (kernel custody) is bound')
    const kinds = kindsOf(storage, runId)
    assert.equal(kinds.includes('v9.option7.unconfigured'), false, 'no model assertion on --no-llm')
    assert.equal(
      kinds.includes('llm.runtime_profile.resolved'),
      false,
      'no runtime profile resolved',
    )

    assert.throws(() => buildV9LiveSeam(session), new RegExp(V9_MODEL_REQUIRED_CODE))
    assert.throws(
      () => buildV9LiveSeam(session, { kind: 'live' }),
      new RegExp(V9_MODEL_REQUIRED_CODE),
    )
    assert.equal(
      kindsOf(storage, runId).filter(k => k === 'v9.option7.unconfigured').length,
      2,
      'the live binding fails closed on the same zero-profile session',
    )
  } finally {
    await session.dispose()
  }
})

test('--no-llm drives the ONE coding-swarm verifier (coding-prove floor), never the retired $0 Autorize stage', async t => {
  const { storage, runId, deps } = await approvedRun(t)
  const graph = composeRun(deps, storage.run(runId))
  const nullSource = createNullTurnSource()
  assert.equal(nullSource.kind, 'null')
  assert.equal(createLlmTurnSource().kind, 'llm')
  await runRunSession(graph, storage.run(runId), nullSource)

  const events = storage.eventsAfter(runId, 0)
  const kinds = events.map(e => e.kind)
  assert.equal(
    kinds.filter(k => k === 'v9.option7.llm_unbound').length,
    1,
    'floor-only, surfaced once',
  )
  const completed = events.filter(e => e.kind === 'v9.option7.completed')
  assert.equal(completed.length, 1, 'settled by runCodingSwarmOnSeam')
  assert.equal(kinds.includes('v9.option7.failed'), false)
  const detail = completed[0]!.detail ?? {}
  assert.equal(
    detail['engineId'],
    codingSwarmEngine.id,
    'the same production engine the agentic mode runs',
  )
  assert.equal(detail['stopReason'], 'floor_complete')
  assert.equal(detail['tokens'], 0)
  const counters = detail['engineCounters'] as Record<string, number>
  assert.equal(counters['coding_swarm.no_llm_floor_only'], 1)
  assert.ok(
    (counters['coding_swarm.floor.ops_probed'] ?? 0) >= 1,
    'the floor probed the catalog route',
  )
  assert.ok(
    (counters['coding_swarm.floor.browser_bootstrap_visits'] ?? 0) >= 1,
    'the depth-0 seed ran, awaited',
  )
  assert.equal(
    kinds.some(k => k.startsWith('autorize.pre_swarm') || k.startsWith('v10.matrix_sweep')),
    false,
    'the retired $0 Autorize + matrix-sweep stage never runs',
  )
  assert.equal(kinds.filter(k => k === 'seam.session.closed').length, 1)
  assert.equal(
    graph.trace.get('seam.session.closed'),
    1,
    'closed exactly once via the shared session close',
  )
  assert.equal(storage.run(runId).status, 'complete')
})
