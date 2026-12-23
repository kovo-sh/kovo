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

/** One Phase-0 runtime discovery pass over a loopback broker serving `served` (404 elsewhere) with their `Link`s. */
async function discover(
  served: Record<string, string>,
  links: Record<string, string>,
  observed: readonly { kind: string; path: string }[],
) {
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
      observedPathsByOrigin: { [ORIGIN]: observed },
    },
  } as unknown as RuntimeSpecDiscoveryParams
  await runRuntimeDeclaredSpecDiscovery(params)
  const summary = events.find(e => e.kind === 'discovery.static_coverage')?.data as {
    static_coverage: string
    specs: { path: string; endpoints: number }[]
    mountPrefixesByOrigin: Record<string, string[]>
  }
  return { summary, probed, endpoints }
}

describe('runRuntimeDeclaredSpecDiscovery under an observed mount', () => {
  it('finds the spec a mounted docs response Link names when every root location is a 404', async () => {
    const { summary, probed, endpoints } = await discover(
      {
        '/app-ctx/api-docs': '<html>docs</html>',
        '/app-ctx/v3/api-docs/main': OPENAPI,
      },
      { '/app-ctx/api-docs': '<v3/api-docs/main>; rel="service-desc"' },
      [{ kind: 'auth_path', path: '/app-ctx/api/v1/auth/login' }],
    )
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

  it('harvests the grouped spec an empty mounted OpenAPI stub defers to through its swagger-config', async () => {
    const stub = JSON.stringify({
      openapi: '3.0.1',
      info: { title: 'app-a', version: '1' },
      paths: {},
    })
    const { summary, probed, endpoints } = await discover(
      {
        '/app-ctx/v3/api-docs': stub,
        '/app-ctx/v3/api-docs/swagger-config': JSON.stringify({
          configUrl: '/app-ctx/v3/api-docs/swagger-config',
          urls: [{ url: '/app-ctx/v3/api-docs/public', name: 'public' }],
        }),
        '/app-ctx/v3/api-docs/public': OPENAPI,
      },
      {},
      [{ kind: 'auth_path', path: '/app-ctx/api/v1/auth/login' }],
    )
    assert.equal(summary.static_coverage, 'runtime_spec')
    assert.equal(summary.specs[0]!.path, '/app-ctx/v3/api-docs/public')
    assert.deepEqual(endpoints, ['GET /app-ctx/api/v1/items/:id'])
    const stubAt = probed.indexOf('/app-ctx/v3/api-docs')
    assert.deepEqual(probed.slice(stubAt), [
      '/app-ctx/v3/api-docs',
      '/app-ctx/v3/api-docs/swagger-config',
      '/app-ctx/v3/api-docs/public',
    ])
    assert.equal(new Set(probed).size, probed.length, 'each location is fetched once')
  })

  it('sends zero swagger-config probes when no spec location serves an OpenAPI stub', async () => {
    const { summary, probed } = await discover(
      { '/app-ctx/api-docs': '<html>docs</html>', '/v3/api-docs': '{"paths": {}}' },
      {},
      [{ kind: 'auth_path', path: '/app-ctx/api/v1/auth/login' }],
    )
    assert.equal(summary.static_coverage, 'none')
    assert.ok(probed.length > 0)
    assert.ok(!probed.some(p => p.endsWith('/swagger-config')), `${probed}`)
  })
})

describe('walkMountedSpecPlan link frontier', () => {
  /** `served[path]` = [body, Link field value]. */
  /** A structural OpenAPI document declaring at least one path (a zero-`paths` stub never projects). */
  const declaresPaths = (body: string): boolean => {
    try {
      const doc = JSON.parse(body) as { openapi?: unknown; paths?: object }
      return doc.openapi !== undefined && Object.keys(doc.paths ?? {}).length > 0
    } catch {
      return false
    }
  }
  const walk = async (
    served: Record<string, readonly [string, string]>,
    plan: { directPaths?: readonly string[]; linksetPaths?: readonly string[] },
    project: (path: string, body: string) => string | null = (path, body) =>
      declaresPaths(body) ? path : null,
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
      project,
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

  const STUB = JSON.stringify({
    openapi: '3.0.1',
    info: { title: 'app-a', version: '1' },
    paths: {},
  })
  const config = (body: Record<string, unknown>): readonly [string, string] => [
    JSON.stringify(body),
    '',
  ]

  it('follows an empty OpenAPI stub to its swagger-config and the urls[].url spec (2 hops)', async () => {
    const { out, fetched } = await walk(
      {
        '/app-ctx/v3/api-docs': [STUB, ''],
        '/app-ctx/v3/api-docs/swagger-config': config({
          configUrl: '/app-ctx/v3/api-docs/swagger-config',
          urls: [{ url: '/app-ctx/v3/api-docs/public', name: 'public' }],
        }),
        '/app-ctx/v3/api-docs/public': [OPENAPI, ''],
      },
      { directPaths: ['/app-ctx/v3/api-docs', '/openapi.json'] },
    )
    assert.deepEqual(out, { kind: 'found', hit: '/app-ctx/v3/api-docs/public' })
    assert.deepEqual(fetched, [
      '/app-ctx/v3/api-docs',
      '/app-ctx/v3/api-docs/swagger-config',
      '/app-ctx/v3/api-docs/public',
    ])
  })

  it('reads a YAML stub, a trailing-slash pathname, and a configUrl -> url chain', async () => {
    const { out, fetched } = await walk(
      {
        '/docs/': ['openapi: 3.0.0\ninfo: {title: app-b, version: "1"}\npaths: {}\n', ''],
        '/docs/swagger-config': config({ configUrl: 'ui/config.json' }),
        '/docs/ui/config.json': config({ url: '../main.json' }),
      },
      { directPaths: ['/docs/'] },
    )
    assert.deepEqual(out, { kind: 'absent' }, 'the url target sits past depth 2')
    assert.deepEqual(fetched, ['/docs/', '/docs/swagger-config', '/docs/ui/config.json'])
  })

  it('drops cross-origin and non-string swagger-config targets', async () => {
    const { out, fetched } = await walk(
      {
        '/v3/api-docs': [STUB, ''],
        '/v3/api-docs/swagger-config': config({
          url: 'https://external.example/app.json',
          urls: [{ url: 7 }, null, { url: '//external.example/b.json' }],
          configUrl: ['/v3/x'],
        }),
      },
      { directPaths: ['/v3/api-docs'] },
    )
    assert.deepEqual(out, { kind: 'absent' })
    assert.deepEqual(fetched, ['/v3/api-docs', '/v3/api-docs/swagger-config'])
  })

  it('sends zero swagger-config probes for a 404, an HTML body, JSON non-specs or a non-empty spec', async () => {
    const plan = { directPaths: ['/a', '/b', '/c', '/d'] }
    const { fetched } = await walk(
      {
        '/b': ['<html>docs</html>', ''],
        '/c': ['{"paths": {}}', ''],
        '/d': [OPENAPI, ''],
      },
      plan,
      () => null, // even a non-empty spec the projector declines (already folded) never defers to a config
    )
    assert.deepEqual(fetched, plan.directPaths)
  })

  it('never reads swagger-config fields off a spec-location body', async () => {
    const { fetched } = await walk(
      { '/api-json': [JSON.stringify({ url: '/leak.json', urls: [{ url: '/leak2.json' }] }), ''] },
      { directPaths: ['/api-json'] },
    )
    assert.deepEqual(fetched, ['/api-json'])
  })
})
