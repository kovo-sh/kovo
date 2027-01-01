/**
 * Zero-flag mode parity (Council 15 C15-2A, DJ-BL S4): `agentic` and `--no-llm` open the SAME `RunSession` over a
 * composed `RunGraph` and differ only by `TurnSource`. On a white-box run the ONE deterministic declared-spec static
 * pass (OpenAPI route IR + declared GraphQL SDL) feeds both modes identically, so `RunSession.digest()` is byte-identical.
 *
 * Hermetic: temp data dir, loopback-free egress stub (no request leaves the process), < 5s.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  currentContractScope,
  defineContract,
  invariant,
} from '../src/server/core/contracts/index.ts'
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { capturedWireTierCounters } from '../src/server/engine/captured-wire-vault.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  openRunSession,
  runRunSession,
  type RunSession,
} from '../src/server/orchestration/run-session.ts'
import {
  createLlmTurnSource,
  createNullTurnSource,
} from '../src/server/orchestration/run-session-turn-sources.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { brokerQuiesceLeaseMethods } from './helpers/verify-quiesce-custody.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'

const ORIGIN = 'https://parity.example.test'

/** Every probe answers a JSON 404: the session shape, not a verdict, is under test. */
const broker = {
  runtime: liveHostRuntime,
  ...brokerQuiesceLeaseMethods(),
  releaseRoundSessionJar: () => 0,
  bindRunEgressSeal: () => undefined,
  bindRunHostExchanges: () => undefined,
  executeHttp: async (req: BrokerHttpRequest) => ({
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
  }),
}

/** A mounted white-box repo: one declared OpenAPI route, one declared GraphQL SDL mutation, and handler source. */
const REPO: Readonly<Record<string, string>> = {
  'openapi.json': JSON.stringify({
    openapi: '3.0.0',
    paths: { '/api/notes/{id}': { get: { responses: {} } } },
  }),
  'schema/notes.graphql': 'type Mutation {\n  archiveNote(id: ID!): Boolean\n}\n',
  'src/notes.ts':
    "export function getNote(req) {\n  if (req.user.role !== 'admin') throw new Error('forbidden')\n" +
    '  return req.params.id\n}\n',
}

/** A running white-box run over a real store, and the inputs `composeRun` builds its graph from. */
async function whiteBoxRun(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mode-parity-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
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
        secret: `tok_parity_a_${randomUUID().replace(/-/g, '')}`,
      },
      {
        handle: 'member-b',
        roleLabel: 'org-b member',
        authKind: 'bearer',
        secret: `tok_parity_b_${randomUUID().replace(/-/g, '')}`,
      },
    ],
  })
  const repoRoot = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'app-a')
  for (const [rel, text] of Object.entries(REPO)) {
    mkdirSync(join(repoRoot, rel, '..'), { recursive: true })
    writeFileSync(join(repoRoot, rel), text)
  }
  storage.upsertEndpoint({
    runId,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/notes/:id',
    source: 'openapi',
  })
  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  t.after(() => disposeRunScope(runId))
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

test('agentic and --no-llm open an identical RunSession digest over the declared-spec static pass', async t => {
  const { storage, runId, deps } = await whiteBoxRun(t)

  const digestOf = async (
    source: Parameters<typeof openRunSession>[2],
  ): Promise<{ digest: ReturnType<RunSession['digest']>; session: RunSession }> => {
    const session = openRunSession(composeRun(deps, storage.run(runId)), storage.run(runId), source)
    const digest = session.digest()
    const drained = await session.dispose()
    assert.equal(drained.errors.length, 0)
    assert.equal(session.closed, true)
    return { digest, session }
  }

  const agentic = await digestOf(createLlmTurnSource())
  const noLlm = await digestOf(createNullTurnSource())
  assert.equal(agentic.session.turnSource, 'llm')
  assert.equal(noLlm.session.turnSource, 'null')
  assert.deepEqual(noLlm.digest, agentic.digest, 'identical session in both modes')

  // The declared-spec pass reached both modes: one OpenAPI route record and the disk SDL mutation.
  assert.equal(agentic.digest.routeIrRecords, 1)
  assert.deepEqual(
    agentic.session.staticSurface.diskSdlOperations.map(o => `${o.type}.${o.field}`),
    ['Mutation.archiveNote'],
  )
  assert.deepEqual(noLlm.session.staticSurface, agentic.session.staticSurface)
  assert.deepEqual(agentic.digest.personas, ['member-b', 'owner-a'])
  assert.deepEqual(agentic.digest.approvedOrigins, [ORIGIN])
})

const DROVE_BROKEN = defineContract('orchestration.test.drove_broken', 'hard_abort')
const DROVE_ODD = defineContract('orchestration.test.drove_odd', 'diagnostic')

test("a run drives under its own contract scope: trips reach the run's events, its close and the supervisor", async t => {
  const { storage, runId, deps } = await whiteBoxRun(t)
  const stderr: string[] = []
  t.mock.method(process.stderr, 'write', (chunk: unknown) => (stderr.push(String(chunk)), true))
  const run = storage.run(runId)
  const graph = withEnv({ KOVO_RUN_TAG: 'pulse-1', KOVO_TRIP_NONCE: '9f2a' }, () =>
    composeRun(deps, run),
  )
  await runRunSession(graph, run, {
    ...createNullTurnSource(),
    drive: async () => {
      assert.equal(currentContractScope(), graph.contracts)
      invariant(DROVE_ODD, false, { odd: 1 })
      // A `catch` around the check hides nothing.
      assert.throws(() => invariant(DROVE_BROKEN, false, { live: 2, forks: 1 }))
    },
  })
  t.mock.restoreAll()
  assert.equal(currentContractScope(), null)
  assert.equal(graph.trace.get('contract.scope.bound'), 1)
  const detailsOf = (kind: string) =>
    storage.client
      .prepare('SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id')
      .all(runId, kind)
      .map(row => JSON.parse(String(row.detail)) as Record<string, unknown>)
  assert.deepEqual(
    detailsOf('contract.violation').map(d => [d.id, d.severity, d.facts]),
    [
      ['orchestration.test.drove_odd', 'diagnostic', { odd: 1 }],
      ['orchestration.test.drove_broken', 'hard_abort', { live: 2, forks: 1 }],
    ],
  )
  assert.deepEqual(detailsOf('seam.session.closed').at(-1)?.contractTrips, [
    { id: 'orchestration.test.drove_odd', severity: 'diagnostic', count: 1 },
    { id: 'orchestration.test.drove_broken', severity: 'hard_abort', count: 1 },
  ])
  assert.deepEqual(
    stderr.filter(line => line.startsWith('[contract-trip] ')),
    [
      `[contract-trip] tag=pulse-1 nonce=9f2a run=${runId} sev=hard_abort id=orchestration.test.drove_broken` +
        ' fact.live=2 fact.forks=1\n',
    ],
  )
})

test('a Phase-0 frame the vault evicted is on record, and the session still opens and closes', async t => {
  const { storage, runId, deps } = await whiteBoxRun(t)
  const graph = composeRun(deps, storage.run(runId))
  const responseBody = JSON.stringify({ text: 'x'.repeat(1024 * 1024) })
  const tiers = () => capturedWireTierCounters(graph.capturedWireVault)
  for (let i = 0; tiers()?.['vault.phase0_evictions'] === 0; i += 1)
    graph.capturedWireVault.record({
      ...{ origin: ORIGIN, method: 'GET', path: `/page-${i}`, responseStatus: 200, responseBody },
      responseHeaders: { 'content-type': 'application/json' },
    })
  await runRunSession(graph, storage.run(runId), {
    ...createNullTurnSource(),
    drive: async () => undefined,
  })
  assert.deepEqual(
    graph.contracts.trips().map(({ first, count }) => [first.id, first.severity, count]),
    [['orchestration.session.phase0_zero_evictions', 'diagnostic', 2]],
    'once at the Phase-0 seal, once at close',
  )
  graph.contracts.assertClean()
})
