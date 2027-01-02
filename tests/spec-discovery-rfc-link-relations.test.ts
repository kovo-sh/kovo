/**
 * Standard served-spec discovery (Rung 1, hermetic, `$0`): RFC 8288 `Link` field values with RFC 8631
 * `rel="service-desc"` and the root-only RFC 9727 `/.well-known/api-catalog` (an RFC 9264 linkset) name the served
 * OpenAPI document; non-description relations, unregistered look-alikes, cross-origin targets and HTML soft-404
 * catalogs name nothing. Driven end to end through the ONE mounted spec walk over a loopback broker.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'

import {
  API_CATALOG_WELL_KNOWN_PATH,
  apiCatalogTargets,
  parseLinkHeader,
  serviceDescTargets,
} from '../src/server/core/http/link-relations.ts'
import {
  buildMountedSpecProbePlan,
  runRuntimeDeclaredSpecDiscovery,
  type RuntimeSpecDiscoveryParams,
} from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const ORIGIN = 'http://127.0.0.1:9'
const base = (path: string): URL => new URL(path, ORIGIN)

const OPENAPI = JSON.stringify({
  openapi: '3.0.0',
  info: { title: 'app-a', version: '1' },
  paths: { '/api/items/{id}': { get: {} } },
})

const SOFT_404 =
  '<!DOCTYPE html>\n<html><head><title>Not found</title></head><body>nope</body></html>'

describe('RFC 8288 Link field values', () => {
  it('parses comma-separated links, quoted / bare params and the first rel only', () => {
    assert.deepEqual(
      parseLinkHeader(
        '</a>; rel="service-desc service-doc"; type="application/openapi+json", ' +
          '<https://x.example/b>;rel=next;rel=service-desc, </c; v=1>; title="a, \\"b\\""',
      ),
      {
        kind: 'links',
        links: [
          { href: '/a', rels: ['service-desc', 'service-doc'] },
          { href: 'https://x.example/b', rels: ['next'] },
          { href: '/c; v=1', rels: [] },
        ],
      },
    )
    assert.deepEqual(parseLinkHeader(''), { kind: 'links', links: [] })
    const none = { kind: 'not_link_syntax' }
    assert.deepEqual(parseLinkHeader('/spec.json; rel=service-desc'), none, 'no <uri>')
    assert.deepEqual(parseLinkHeader('</a> rel=service-desc'), none, 'missing ";"')
    assert.deepEqual(parseLinkHeader(SOFT_404), none, 'an HTML body')
  })

  it('a malformed element never hides the well-formed ones before or after it', () => {
    const spec = '</openapi.json>; rel="service-desc"'
    const broken = [
      '</app.css> rel=preload',
      '</app.css>; =style',
      '</app.css',
      'x; title="a, b"',
      '</app.css>; as=',
    ]
    for (const bad of broken) {
      for (const value of [`${bad}, ${spec}`, `${spec}, ${bad}`]) {
        assert.deepEqual(
          parseLinkHeader(value),
          {
            kind: 'partial',
            links: [{ href: '/openapi.json', rels: ['service-desc'] }],
            malformedCount: 1,
          },
          value,
        )
        assert.deepEqual(serviceDescTargets(value, base('/')), ['/openapi.json'], value)
      }
    }
    // A comma inside a malformed element's quoted string starts no element.
    const quoted = 'x; title="a, </evil.json>; rel=service-desc"'
    assert.deepEqual(serviceDescTargets(`${quoted}, ${spec}`, base('/')), ['/openapi.json'])
    // A trailing or doubled `;` is an empty parameter, not an error (RFC 8288 Appendix B.3).
    assert.deepEqual(parseLinkHeader(`</openapi.json>;; rel="service-desc";, </b>;`), {
      kind: 'links',
      links: [
        { href: '/openapi.json', rels: ['service-desc'] },
        { href: '/b', rels: [] },
      ],
    })
  })

  it('reads a body-cap-sized run of never-closed elements in linear time', () => {
    // Searching for `>` past the next `<` rescans the whole rest per element: minutes of blocked event loop here.
    const count = 2_000_000
    const open = '<,'.repeat(count)
    const spec = '</openapi.json>; rel="service-desc"'
    const started = performance.now()
    assert.deepEqual(parseLinkHeader(open), { kind: 'not_link_syntax' }, 'no ">" at all')
    assert.deepEqual(
      parseLinkHeader(`${open}${spec}`),
      {
        kind: 'partial',
        links: [{ href: '/openapi.json', rels: ['service-desc'] }],
        malformedCount: count,
      },
      'the only ">" closes the last element',
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'unclosed-link-elements',
      ms: performance.now() - started,
      budgetMs: 2_000,
    })
  })

  it('accepts service-desc among other rels, ignores describedby and unregistered look-alikes', () => {
    assert.deepEqual(
      serviceDescTargets('</openapi/v1.json>; rel="service-desc service-doc"', base('/api')),
      ['/openapi/v1.json'],
    )
    assert.deepEqual(serviceDescTargets('</docs>; rel="describedby"', base('/')), [])
    assert.deepEqual(serviceDescTargets('</spec.json>; rel="x-service-description"', base('/')), [])
    assert.deepEqual(serviceDescTargets('</spec.json>; rel="SERVICE-DESC"', base('/')), [
      '/spec.json',
    ])
  })

  it('resolves relative targets against the response URL and drops cross-origin ones', () => {
    assert.deepEqual(serviceDescTargets('<spec.yaml>; rel=service-desc', base('/app-ctx/api/')), [
      '/app-ctx/api/spec.yaml',
    ])
    assert.deepEqual(
      serviceDescTargets('<https://other.example/spec.json>; rel=service-desc', base('/')),
      [],
    )
    assert.deepEqual(
      serviceDescTargets('<//other.example/spec.json>; rel=service-desc', base('/')),
      [],
    )
  })
})

describe('RFC 9727 API catalog (RFC 9264 linkset)', () => {
  it('reads JSON linkset item / service-desc targets, same-origin only', () => {
    const catalog = JSON.stringify({
      linkset: [
        {
          anchor: `${ORIGIN}${API_CATALOG_WELL_KNOWN_PATH}`,
          item: [{ href: '/api/v1' }, { href: 'https://other.example/api' }],
        },
        {
          anchor: `${ORIGIN}/api/v1`,
          'service-desc': [{ href: '/api/v1/openapi.json' }],
          describedby: [{ href: '/d' }],
        },
      ],
    })
    assert.deepEqual(apiCatalogTargets(catalog, base(API_CATALOG_WELL_KNOWN_PATH)), [
      '/api/v1',
      '/api/v1/openapi.json',
    ])
  })

  it('reads the application/linkset text form', () => {
    const text = '</api/v1>; rel="item",\n  </api/v1/openapi.yaml>; rel="service-desc"\n'
    assert.deepEqual(apiCatalogTargets(text, base(API_CATALOG_WELL_KNOWN_PATH)), [
      '/api/v1',
      '/api/v1/openapi.yaml',
    ])
  })

  it('an HTML soft-404 or arbitrary JSON catalog body names nothing', () => {
    assert.deepEqual(apiCatalogTargets(SOFT_404, base(API_CATALOG_WELL_KNOWN_PATH)), [])
    assert.deepEqual(
      apiCatalogTargets('{"items":[{"href":"/x"}]}', base(API_CATALOG_WELL_KNOWN_PATH)),
      [],
    )
  })

  it('probes the catalog at the origin root only', () => {
    assert.deepEqual(buildMountedSpecProbePlan(['/app-ctx/api']).linksetPaths, [
      API_CATALOG_WELL_KNOWN_PATH,
    ])
  })
})

interface Served {
  readonly status?: number
  readonly body: string
  readonly link?: string
}

/** Run Phase-0 runtime spec discovery against a loopback broker serving `served` (all else a 404 with `notFoundLink`). */
async function discover(served: Readonly<Record<string, Served>>, notFoundLink = '') {
  const probed: string[] = []
  const { store, events } = realRunStore(after, { runs: ['run-rfc'] })
  const params = {
    storage: store,
    runId: 'run-rfc',
    scopeRevision: 0,
    tier: 1,
    budgetRequests: 0,
    broker: {
      async executeHttp(req: { pathAndQuery: string }) {
        const hit = served[req.pathAndQuery]
        const body = hit?.body ?? SOFT_404
        const link = hit === undefined ? notFoundLink : (hit.link ?? '')
        return {
          status: hit === undefined ? 404 : (hit.status ?? 200),
          respHeaders: link === '' ? {} : { Link: link },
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
    assignmentId: 'asg-rfc',
    onExchange: (ex: { pathAndQuery: string }) => {
      probed.push(ex.pathAndQuery)
      return `ex-${probed.length}`
    },
    requestTimeoutMs: 1_000,
    handoff: {
      liveOrigins: [ORIGIN],
      staticRowsByOrigin: {},
      prepassRequestsUsed: 0,
      observedPathsByOrigin: {},
      rootServiceDescPathsByOrigin: {},
    },
  } as unknown as RuntimeSpecDiscoveryParams
  await runRuntimeDeclaredSpecDiscovery(params)
  const summary = events('discovery.static_coverage')[0]?.detail as unknown as {
    static_coverage: string
    specs: { path: string; endpoints: number }[]
  }
  return { summary, probed }
}

describe('runRuntimeDeclaredSpecDiscovery over standard web links', () => {
  it('follows a 2xx response Link rel="service-desc" to a non-conventional spec location', async () => {
    const { summary, probed } = await discover({
      '/api-docs': {
        body: '<html>docs</html>',
        link: '</contract/v1.json>; rel="service-desc service-doc"',
      },
      '/contract/v1.json': { body: OPENAPI },
    })
    assert.equal(summary.static_coverage, 'runtime_spec')
    assert.deepEqual(
      summary.specs.map(s => s.path),
      ['/contract/v1.json'],
    )
    assert.equal(probed[probed.indexOf('/api-docs') + 1], '/contract/v1.json')
  })

  it('walks /.well-known/api-catalog -> item -> service-desc', async () => {
    const { summary, probed } = await discover({
      [API_CATALOG_WELL_KNOWN_PATH]: {
        body: JSON.stringify({
          linkset: [
            { anchor: `${ORIGIN}${API_CATALOG_WELL_KNOWN_PATH}`, item: [{ href: '/svc' }] },
          ],
        }),
      },
      '/svc': { body: '{"ok":true}', link: '</svc/description>; rel=service-desc' },
      '/svc/description': { body: OPENAPI },
    })
    assert.deepEqual(
      summary.specs.map(s => s.path),
      ['/svc/description'],
    )
    assert.deepEqual(probed.slice(-3), [API_CATALOG_WELL_KNOWN_PATH, '/svc', '/svc/description'])
    assert.equal(new Set(probed).size, probed.length, 'each location is fetched once')
  })

  it('an HTML soft-404 catalog, describedby, look-alike rels and cross-origin targets yield 0 rows', async () => {
    const { summary, probed } = await discover({
      [API_CATALOG_WELL_KNOWN_PATH]: { body: SOFT_404 },
      '/openapi.json': {
        body: SOFT_404,
        link: '</docs>; rel="describedby", </x.json>; rel="x-service-description", <https://other.example/spec.json>; rel=service-desc',
      },
      '/docs': { body: OPENAPI },
      '/x.json': { body: OPENAPI },
    })
    assert.equal(summary.static_coverage, 'none')
    assert.deepEqual(summary.specs, [])
    assert.ok(
      !probed.includes('/docs') && !probed.includes('/x.json'),
      `followed a non-spec link: ${probed}`,
    )
  })

  it('never follows a Link on a non-2xx response', async () => {
    const { summary, probed } = await discover(
      { '/hidden/spec.json': { body: OPENAPI } },
      '</hidden/spec.json>; rel=service-desc',
    )
    assert.equal(summary.static_coverage, 'none')
    assert.ok(!probed.includes('/hidden/spec.json'))
  })
})
