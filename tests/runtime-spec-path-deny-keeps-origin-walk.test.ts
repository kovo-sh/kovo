/**
 * Proof: a path-level admission denial (operator `explicit_denylist` on one canonical spec location) must not end the
 * runtime spec walk for the whole origin. Admission turns any deny decision into `BrokerDenied` (`toBrokerDenied`),
 * so the stub broker throws exactly that for `/openapi.json` and serves a structural spec at `/v3/api-docs`, a later
 * direct location on the same origin. The clean twin (no denylist) shows the stub otherwise finds the spec.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { BrokerDenied } from '../src/server/boundary/transport/broker.ts'
import {
  runRuntimeDeclaredSpecDiscovery,
  type RuntimeSpecDiscoveryParams,
} from '../src/server/discovery/providers/runtime-spec-discovery.ts'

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

async function discover(deniedPaths: ReadonlySet<string>) {
  const served: Record<string, string> = { '/v3/api-docs': OPENAPI }
  const attempted: string[] = []
  const events: { kind: string; data: unknown }[] = []
  const params = {
    storage: {
      event: (_run: string, kind: string, _label: string, data: unknown) =>
        events.push({ kind, data }),
      upsertEndpoint: () => ({ id: 'ep-1' }),
      upsertEndpointParam: () => undefined,
    },
    runId: 'run-path-deny',
    scopeRevision: 1,
    tier: 1,
    budgetRequests: 0,
    broker: {
      async executeHttp(req: { pathAndQuery: string }) {
        attempted.push(req.pathAndQuery)
        if (deniedPaths.has(req.pathAndQuery))
          throw new BrokerDenied(
            `Route ${req.pathAndQuery} is explicitly denylisted.`,
            'explicit_denylist',
          )
        const body = served[req.pathAndQuery] ?? 'not found'
        return {
          status: req.pathAndQuery in served ? 200 : 404,
          body,
          bodyBytes: body.length,
          bodyTruncated: false,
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
    },
  } as unknown as RuntimeSpecDiscoveryParams
  await runRuntimeDeclaredSpecDiscovery(params)
  const summary = events.find(e => e.kind === 'discovery.static_coverage')?.data as CoverageSummary
  return { summary, attempted }
}

describe('runtime spec discovery under a path-level admission denial', () => {
  it('clean twin: with no denial the served /v3/api-docs spec is projected', async () => {
    const { summary } = await discover(new Set())
    assert.equal(summary.static_coverage, 'runtime_spec')
    assert.equal(summary.specs[0]!.path, '/v3/api-docs')
  })

  it('a denylisted /openapi.json does not stop probing the other spec locations on the origin', async () => {
    const { summary, attempted } = await discover(new Set(['/openapi.json']))
    assert.ok(attempted.includes('/openapi.json'), 'the denied location was attempted first')
    assert.ok(
      attempted.includes('/v3/api-docs'),
      `later locations must still be probed; attempted=${JSON.stringify(attempted)}`,
    )
    assert.equal(summary.static_coverage, 'runtime_spec')
    assert.equal(summary.specs[0]!.path, '/v3/api-docs')
  })
})
