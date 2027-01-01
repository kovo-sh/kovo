/**
 * Proof: a path-level admission denial (operator `explicit_denylist` on one canonical spec location) must not end the
 * runtime spec walk for the whole origin, while an origin-wide denylist entry (same `explicit_denylist` reason code)
 * still stops it at the first request and reports the origin under `stops`. The requests go through the real broker, whose
 * admission engine holds the denylist, to an app on this computer that serves a structural spec at `/v3/api-docs`, a later
 * direct location on the same origin. The clean twin (no denylist) shows the walk otherwise finds the spec.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  RequestAdmissionEngine,
  type AdmissionExplicitDenylist,
} from '../src/server/boundary/transport/request-admission.ts'
import { runRuntimeDeclaredSpecDiscovery } from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realGrant } from './helpers/real-grant.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const OPENAPI = JSON.stringify({
  openapi: '3.0.0',
  info: { title: 'app-a', version: '1' },
  paths: {
    '/api/v1/items/{id}': {
      get: { parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }] },
    },
  },
})

/** The real broker; `attempted` lists each location it was asked for, sent or refused. */
class AskedBroker extends SealedRunBroker {
  readonly attempted: string[] = []

  override executeHttp(...args: Parameters<SealedRunBroker['executeHttp']>) {
    this.attempted.push(args[0].pathAndQuery)
    return super.executeHttp(...args)
  }
}

async function discover(
  t: TestContext,
  denylistOf: (origin: string) => AdmissionExplicitDenylist = () => ({}),
) {
  const { origin } = await listenDisposable(t, (req, res) => {
    const found = req.url === '/v3/api-docs'
    res.writeHead(found ? 200 : 404).end(found ? OPENAPI : 'not found')
  })
  const { grant, run, assignmentId, stored } = realGrant(t, {
    origins: [origin],
    capabilityTier: 1,
  })
  const broker = new AskedBroker({
    admissionEngine: new RequestAdmissionEngine({ explicitDenylist: denylistOf(origin), env: {} }),
  })
  t.after(() => broker.closeTransport())
  const returned = await runRuntimeDeclaredSpecDiscovery({
    ...{ storage: stored.store, runId: run.id, scopeRevision: run.scopeRevision, assignmentId },
    ...{ tier: run.capabilityTier, budgetRequests: 0, broker, grant },
    signal: AbortSignal.timeout(4_000),
    onExchange: () => 'ex',
    requestTimeoutMs: 1_000,
    handoff: {
      liveOrigins: [origin],
      staticRowsByOrigin: {},
      prepassRequestsUsed: 0,
      observedPathsByOrigin: {},
      rootServiceDescPathsByOrigin: {},
    },
  })
  const [reported] = stored.events('discovery.static_coverage')
  assert.deepEqual(reported?.detail, returned, 'the stored summary is the one the walk returned')
  return { origin, summary: returned, attempted: broker.attempted }
}

describe('runtime spec discovery under a path-level admission denial', () => {
  it('clean twin: with no denial the served /v3/api-docs spec is projected', async t => {
    const { summary } = await discover(t)
    assert.equal(summary.static_coverage, 'runtime_spec')
    assert.equal(summary.specs[0]!.path, '/v3/api-docs')
  })

  it('a denylisted /openapi.json does not stop probing the other spec locations on the origin', async t => {
    const { summary, attempted } = await discover(t, () => ({ pathPrefixes: ['/openapi.json'] }))
    assert.ok(attempted.includes('/openapi.json'), 'the denied location was attempted first')
    assert.ok(
      attempted.includes('/v3/api-docs'),
      `later locations must still be probed; attempted=${JSON.stringify(attempted)}`,
    )
    assert.equal(summary.static_coverage, 'runtime_spec')
    assert.equal(summary.specs[0]!.path, '/v3/api-docs')
  })

  it('an origin-wide denylist entry (same reason code) still stops the walk and is reported under stops', async t => {
    const { origin, summary, attempted } = await discover(t, o => ({ origins: [o] }))
    assert.deepEqual(attempted, ['/openapi.json'], 'the walk ends at the first origin-wide denial')
    assert.equal(summary.static_coverage, 'none')
    assert.deepEqual(summary.specs, [])
    assert.deepEqual(summary.stops, [{ origin, reason: 'broker_denied' }])
  })
})
