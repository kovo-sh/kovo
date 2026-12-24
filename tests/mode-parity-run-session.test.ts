/**
 * Zero-flag mode parity (Council 15 C15-2A, DJ-BL S4): `agentic` and `--no-llm` open the SAME `RunSession` over a
 * composed `RunGraph` and differ only by `TurnSource`. On a white-box run the ONE deterministic declared-spec static
 * pass (OpenAPI route IR + declared GraphQL SDL) feeds both modes identically, and the retired static policy / ORM
 * extractors contribute nothing in either mode (`policyLeads: 0`), so `RunSession.digest()` is byte-identical.
 *
 * Hermetic: temp data dir, loopback-free egress stub (no request leaves the process), < 5s.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { openRunSession, type RunSession } from '../src/server/orchestration/run-session.ts'
import {
  createLlmTurnSource,
  createNullTurnSource,
} from '../src/server/orchestration/run-session-turn-sources.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { brokerQuiesceLeaseMethods } from './helpers/verify-quiesce-custody.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://parity.example.test'

/** Every probe answers a JSON 404: the session shape, not a verdict, is under test. */
const broker = {
  runtime: liveHostRuntime,
  ...brokerQuiesceLeaseMethods(),
  releaseRoundSessionJar: () => 0,
  bindRunEgressSeal: () => undefined,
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

test('agentic and --no-llm open an identical RunSession digest over the declared-spec static pass', async t => {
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
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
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
  assert.ok(agentic.digest.sdlOperations >= 1, 'disk SDL feeds the session SDL catalog')
  // Retired static extractors: no policy leads / host role premises in either mode.
  assert.equal(agentic.digest.policyLeads, 0)
  assert.deepEqual(agentic.session.staticSurface.hostRolePremises, [])
  assert.deepEqual(agentic.digest.personas, ['member-b', 'owner-a'])
  assert.deepEqual(agentic.digest.approvedOrigins, [ORIGIN])
})
