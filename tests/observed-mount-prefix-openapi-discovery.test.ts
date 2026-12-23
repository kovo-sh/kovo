/**
 * Observed-mount-prefix served OpenAPI discovery: a context-mounted app whose root `/openapi.json` is a 404 but whose
 * auth URL / root redirect / live wire paths reveal `/app-ctx/...` gets its spec probed under the mount (conventional
 * locations, self-named `/app-ctx/app-ctx.json`, RFC 8288 `Link: rel="service-desc"` targets followed to the spec).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  expandMountPrefixAncestors,
  inferObservedLiveMountPrefixes,
  rootRedirectMountPrefix,
} from '../src/server/core/url/mount-prefix.ts'
import {
  buildMountedSpecProbePlan,
  isRuntimeDeclaredSpecProbePath,
  runRuntimeDeclaredSpecDiscovery,
  type MountedSpecFetchOutcome,
  type RuntimeSpecDiscoveryParams,
  walkMountedSpecPlan,
} from '../src/server/discovery/providers/runtime-spec-discovery.ts'

const ORIGIN = 'http://127.0.0.1:9'

const OPENAPI = JSON.stringify({
  openapi: '3.0.0',
  info: { title: 'app-a', version: '1' },
  paths: {
    '/app-ctx/api/v1/items/{id}': {
      get: { parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }] },
    },
  },
})

describe('core mount-prefix inference', () => {
  it('expands every ancestor, shallowest first', () => {
    assert.deepEqual(expandMountPrefixAncestors(['/app-ctx/api/v1', '/app-ctx']), [
      '/app-ctx',
      '/app-ctx/api',
      '/app-ctx/api/v1',
    ])
  })

  it('reads a root-redirect mount only when the path continues past a literal first segment', () => {
    assert.equal(rootRedirectMountPrefix('/app-ctx/login?next=%2F'), '/app-ctx')
    assert.equal(rootRedirectMountPrefix('/app-ctx/'), '/app-ctx')
    assert.equal(rootRedirectMountPrefix('/login'), null)
    assert.equal(rootRedirectMountPrefix('/42/home'), null)
    assert.equal(rootRedirectMountPrefix('//other.example/x/y'), null)
  })

  it('infers prefixes from auth pathnames, root redirects and a dominant live run', () => {
    assert.deepEqual(
      inferObservedLiveMountPrefixes([
        { kind: 'auth_path', path: '/app-ctx/api/v1/auth/login' },
        { kind: 'root_redirect', path: '/web/home' },
        { kind: 'live_shape', path: '/svc/api/orders' },
        { kind: 'live_shape', path: '/svc/api/users?page=2' },
        { kind: 'live_shape', path: '/svc/api/items/17' },
      ]),
      ['/svc/api', '/app-ctx/api/v1/auth', '/web'],
    )
  })

  it('reads a host-recorded health pathname as its literal directory, 2- and 3-segment alike', () => {
    assert.deepEqual(
      inferObservedLiveMountPrefixes([
        { kind: 'health_path', path: '/app-ctx/actuator/health' },
        { kind: 'health_path', path: '/app-b/health' },
        { kind: 'health_path', path: '/health' },
        { kind: 'health_path', path: '/7/health' },
      ]),
      ['/app-ctx/actuator', '/app-b'],
    )
  })
})

describe('mounted spec probe plan', () => {
  it('probes conventional and self-named locations under every ancestor, then the root', () => {
    const plan = buildMountedSpecProbePlan(['/app-ctx/api/v1'])
    for (const p of [
      '/app-ctx/api-docs',
      '/app-ctx/app-ctx.json',
      '/app-ctx/api/openapi.json',
      '/openapi.json',
    ])
      assert.ok(plan.directPaths.includes(p), p)
    assert.ok(
      !plan.directPaths.includes('/app-ctx/api/api/openapi.json'),
      'no doubled /api segment',
    )
    assert.ok(
      plan.directPaths.indexOf('/app-ctx/api-docs') < plan.directPaths.indexOf('/openapi.json'),
    )
    assert.ok(!plan.directPaths.some(p => p.includes('swagger-ui')), 'no Swagger-UI page guesses')
    assert.deepEqual(
      plan.linksetPaths,
      ['/.well-known/api-catalog'],
      'the API catalog is root-only',
    )
    assert.equal(new Set(plan.directPaths).size, plan.directPaths.length)
  })

  it('marks only the exact conventional root spec locations as probe paths, never suffix look-alikes', () => {
    for (const p of [
      '/openapi.json',
      '/v3/api-docs',
      '/api/openapi.json',
      '/.well-known/api-catalog',
    ])
      assert.equal(isRuntimeDeclaredSpecProbePath(p), true, p)
    for (const p of [
      '/api/orders',
      '/api/projects/{id}/docs',
      '/app-ctx/items.json',
      '/api/docs',
      '/reports/reports.json',
      '/app-ctx/app-ctx.json',
      '/app-ctx/api-docs',
      '/app-ctx/.well-known/api-catalog',
    ])
      assert.equal(isRuntimeDeclaredSpecProbePath(p), false, p)
  })
})

describe('runRuntimeDeclaredSpecDiscovery under an observed mount', () => {
  it('finds the spec a mounted docs response Link names when every root location is a 404', async () => {
    const served: Record<string, string> = {
      '/app-ctx/api-docs': '<html>docs</html>',
      '/app-ctx/v3/api-docs/main': OPENAPI,
    }
    const links: Record<string, string> = {
      '/app-ctx/api-docs': '<v3/api-docs/main>; rel="service-desc"',
    }
    const probed: string[] = []
    const events: { kind: string; data: unknown }[] = []
    const endpoints: string[] = []
    const params = {
      storage: {
        event: (_run: string, kind: string, _label: string, data: unknown) =>
          events.push({ kind, data }),
        upsertEndpoint: (row: { method: string; pathTemplate: string }) => {
          endpoints.push(`${row.method} ${row.pathTemplate}`)
          return { id: `ep-${endpoints.length}` }
        },
        upsertEndpointParam: () => undefined,
      },
      runId: 'run-mount',
      scopeRevision: 1,
      tier: 1,
      budgetRequests: 0,
      broker: {
        async executeHttp(req: { pathAndQuery: string }) {
          const body = served[req.pathAndQuery]
          const link = links[req.pathAndQuery]
          return {
            status: body === undefined ? 404 : 200,
            respHeaders: link === undefined ? {} : { link },
            body: body ?? 'not found',
            bodyBytes: (body ?? 'not found').length,
            bodyTruncated: false,
            pathAndQuery: req.pathAndQuery,
          }
        },
      },
      grant: { canRead: (o: string) => o === ORIGIN },
      signal: AbortSignal.timeout(4_000),
      assignmentId: 'asg-mount',
      onExchange: (ex: { pathAndQuery: string }) => {
        probed.push(ex.pathAndQuery)
        return `ex-${probed.length}`
      },
      requestTimeoutMs: 1_000,
      handoff: {
        liveOrigins: [ORIGIN],
        staticRowsByOrigin: {},
        prepassRequestsUsed: 0,
        observedPathsByOrigin: {
          [ORIGIN]: [{ kind: 'auth_path', path: '/app-ctx/api/v1/auth/login' }],
        },
      },
    } as unknown as RuntimeSpecDiscoveryParams
    await runRuntimeDeclaredSpecDiscovery(params)
    const summary = events.find(e => e.kind === 'discovery.static_coverage')?.data as {
      static_coverage: string
      specs: { path: string; endpoints: number }[]
      mountPrefixesByOrigin: Record<string, string[]>
    }
    assert.equal(summary.static_coverage, 'runtime_spec')
    assert.deepEqual(summary.mountPrefixesByOrigin[ORIGIN], ['/app-ctx/api/v1/auth'])
    assert.equal(summary.specs[0]!.path, '/app-ctx/v3/api-docs/main')
    assert.equal(summary.specs[0]!.endpoints, 1)
    assert.deepEqual(endpoints, ['GET /app-ctx/api/v1/items/:id'])
    assert.equal(probed.at(-1), '/app-ctx/v3/api-docs/main', 'stops at the first structural spec')
    assert.ok(
      !probed.includes('/openapi.json'),
      'the declared service-desc link is followed at once, before the root location guesses',
    )
    assert.equal(new Set(probed).size, probed.length, 'each location is fetched once')
  })
})

describe('walkMountedSpecPlan link frontier', () => {
  /** `served[path]` = [body, Link field value]. */
  const walk = async (
    served: Record<string, readonly [string, string]>,
    plan: { directPaths?: readonly string[]; linksetPaths?: readonly string[] },
  ) => {
    const fetched: string[] = []
    const out = await walkMountedSpecPlan<string, never>(
      { directPaths: plan.directPaths ?? [], linksetPaths: plan.linksetPaths ?? [] },
      ORIGIN,
      async (path): Promise<MountedSpecFetchOutcome<never>> => {
        fetched.push(path)
        const hit = served[path]
        return hit === undefined
          ? { kind: 'skip' }
          : { kind: 'body', text: hit[0], linkHeader: hit[1] }
      },
      (path, body) => (body.includes('"openapi"') ? path : null),
    )
    return { out, fetched }
  }
  const desc = (href: string): string => `<${href}>; rel="service-desc"`

  it('follows catalog -> item -> service-desc (2 hops) from the root API catalog', async () => {
    const { out, fetched } = await walk(
      {
        '/.well-known/api-catalog': [
          JSON.stringify({
            linkset: [
              { anchor: `${ORIGIN}/.well-known/api-catalog`, item: [{ href: '/app-ctx/api' }] },
            ],
          }),
          '',
        ],
        '/app-ctx/api': ['{}', desc('/app-ctx/app.json')],
        '/app-ctx/app.json': [OPENAPI, ''],
      },
      { linksetPaths: ['/.well-known/api-catalog'] },
    )
    assert.deepEqual(out, { kind: 'found', hit: '/app-ctx/app.json' })
    assert.deepEqual(fetched, ['/.well-known/api-catalog', '/app-ctx/api', '/app-ctx/app.json'])
  })

  it('terminates an A -> B -> A link cycle, fetching each location once', async () => {
    const { out, fetched } = await walk(
      { '/a': ['{}', desc('/b')], '/b': ['{}', desc('/a')] },
      { directPaths: ['/a'] },
    )
    assert.deepEqual(out, { kind: 'absent' })
    assert.deepEqual(fetched, ['/a', '/b'])
  })

  it('never follows a third hop', async () => {
    const { out, fetched } = await walk(
      {
        '/c0': ['{}', desc('/c1')],
        '/c1': ['{}', desc('/c2')],
        '/c2': ['{}', desc('/c3')],
        '/c3': [OPENAPI, ''],
      },
      { directPaths: ['/c0'] },
    )
    assert.deepEqual(out, { kind: 'absent' })
    assert.deepEqual(fetched, ['/c0', '/c1', '/c2'])
  })

  it('rejects cross-origin links at every hop', async () => {
    const { out, fetched } = await walk(
      {
        '/app-ctx/api-docs': ['{}', desc('/app-ctx/api-docs/main')],
        '/app-ctx/api-docs/main': ['{}', desc('https://external.example/app.json')],
      },
      { directPaths: ['/app-ctx/api-docs'] },
    )
    assert.deepEqual(out, { kind: 'absent' })
    assert.deepEqual(fetched, ['/app-ctx/api-docs', '/app-ctx/api-docs/main'])
  })
})
