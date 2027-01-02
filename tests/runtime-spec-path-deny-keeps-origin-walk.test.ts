/**
 * Proof: a refusal of one path (a location that the app's own `Link` header declares and the gate cannot read safely) must
 * not end the runtime spec walk for the whole origin, while a refusal of the origin (the operator withdrew it) still
 * stops it at the first request and reports the origin under `stops`. The stub broker runs every request through
 * the real `RequestAdmissionEngine` + `RequestBroker.enforceAdmission` (-> `toBrokerDenied`), so the thrown
 * `BrokerDenied` is exactly what production raises, and serves a structural spec at `/v3/api-docs`, a later direct
 * location on the same origin. The clean twin (no refusal) shows the stub otherwise finds the spec.
 */
import assert from 'node:assert/strict'
import { after, describe, it, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  RequestAdmissionEngine,
  type AdmissionDecision,
} from '../src/server/boundary/transport/request-admission.ts'
import {
  runRuntimeDeclaredSpecDiscovery,
  type RuntimeSpecDiscoveryParams,
} from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:9'

const OPENAPI = JSON.stringify({
  openapi: '3.0.0',
  info: { title: 'app-a', version: '1' },
  paths: {
    '/api/v1/items/{id}': {
      get: { parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }] },
    },
  },
})

interface CoverageSummary {
  readonly static_coverage: string
  readonly specs: readonly { readonly path: string }[]
  readonly stops: readonly { readonly origin: string; readonly reason: string }[]
}

type EnforceSeam = {
  enforceAdmission(d: AdmissionDecision, req: { pathAndQuery: string }, grant: Grant): void
}

async function discover(
  t: TestContext,
  { declared = [], withdrawn = false }: { declared?: readonly string[]; withdrawn?: boolean } = {},
) {
  const engine = new RequestAdmissionEngine()
  const { grant: admissionGrant, withdraw } = realGrant(t, { origins: [ORIGIN], capabilityTier: 1 })
  if (withdrawn) withdraw(ORIGIN)
  const seam = new RequestBroker() as unknown as EnforceSeam
  const served: Record<string, string> = { '/v3/api-docs': OPENAPI }
  const attempted: string[] = []
  const { store, events } = realRunStore(after, { runs: ['run-path-deny'] })
  const params = {
    storage: store,
    runId: 'run-path-deny',
    scopeRevision: 0,
    tier: 1,
    budgetRequests: 0,
    broker: {
      async executeHttp(req: { pathAndQuery: string }) {
        attempted.push(req.pathAndQuery)
        const decision = engine.admit(
          { origin: ORIGIN, method: 'GET', pathAndQuery: req.pathAndQuery },
          admissionGrant,
        )
        seam.enforceAdmission(decision, req, admissionGrant)
        const body = served[req.pathAndQuery] ?? 'not found'
        return {
          status: req.pathAndQuery in served ? 200 : 404,
          body,
          bodyBytes: body.length,
          bodyTruncated: false,
          finalOrigin: ORIGIN,
          pathAndQuery: req.pathAndQuery,
        }
      },
    },
    grant: { canRead: (o: string) => o === ORIGIN },
    signal: AbortSignal.timeout(4_000),
    assignmentId: 'asg-path-deny',
    onExchange: () => 'ex',
    requestTimeoutMs: 1_000,
    handoff: {
      liveOrigins: [ORIGIN],
      staticRowsByOrigin: {},
      prepassRequestsUsed: 0,
      observedPathsByOrigin: {},
      rootServiceDescPathsByOrigin: { [ORIGIN]: declared },
    },
  } as unknown as RuntimeSpecDiscoveryParams
  await runRuntimeDeclaredSpecDiscovery(params)
  const summary = events('discovery.static_coverage')[0]?.detail as unknown as CoverageSummary
  return { summary, attempted }
}

describe('runtime spec discovery under a path-level admission denial', () => {
  it('clean twin: with no denial the served /v3/api-docs spec is projected', async t => {
    const { summary } = await discover(t)
    assert.equal(summary.static_coverage, 'runtime_spec')
    assert.equal(summary.specs[0]!.path, '/v3/api-docs')
  })

  it('a declared location the gate refuses does not stop probing the other ones on the origin', async t => {
    const refused = '/docs%2Fopenapi.json'
    const { summary, attempted } = await discover(t, { declared: [refused] })
    assert.equal(attempted[0], refused, 'the refused location was attempted first')
    assert.ok(
      attempted.includes('/v3/api-docs'),
      `later locations must still be probed; attempted=${JSON.stringify(attempted)}`,
    )
    assert.equal(summary.static_coverage, 'runtime_spec')
    assert.equal(summary.specs[0]!.path, '/v3/api-docs')
    assert.deepEqual(summary.stops, [])
  })

  it('an origin that the operator withdrew still stops the walk and is reported under stops', async t => {
    const { summary, attempted } = await discover(t, { withdrawn: true })
    assert.deepEqual(attempted, ['/openapi.json'], 'the walk ends at the first origin-wide denial')
    assert.equal(summary.static_coverage, 'none')
    assert.deepEqual(summary.specs, [])
    assert.deepEqual(summary.stops, [{ origin: ORIGIN, reason: 'broker_denied' }])
  })
})
