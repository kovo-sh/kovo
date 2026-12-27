/**
 * Server-minted created-object id named by a `201` / `302` / `303` `Location` header @kernel.
 *
 * `extractServerMintedLocationId` binds only the single child segment below the create's request path, on the same
 * origin, never reflected by the create request and never seen earlier in the transcript; `createdObjectIdForProbe`
 * consults it only for an empty / non-JSON create body.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { createdObjectIdForProbe } from '../src/server/kernel/support/canary-request-planes.ts'
import { extractServerMintedLocationId } from '../src/server/kernel/support/created-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
} from '../src/server/kernel/support/typed-outcome.ts'
import { cpuTimed } from './helpers/cpu-time.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const CANARY = 'kovo_tc_5b1d93e07a2c4f68b9e0d1c2a3f4b5c6'
const MINTED = '9f8e7d6c5b4a'
const OWNER_AUTH = 'Bearer location-owner-a'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly location?: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string
  readonly responseBody?: string
  readonly responseJson?: unknown
  readonly persona?: string
}

function ex(s: Spec): OracleExchangeLike {
  const responseHeaders: Record<string, string> =
    s.location === undefined ? {} : { location: s.location }
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'POST',
    path: s.path,
    requestHeaders: {
      'content-type': 'application/json',
      authorization: OWNER_AUTH,
      ...s.requestHeaders,
    },
    requestBody: s.requestBody ?? JSON.stringify({ name: CANARY }),
    status: s.status,
    responseHeaders,
    ...(s.responseBody === undefined ? {} : { responseBody: s.responseBody }),
    ...(s.responseJson === undefined ? {} : { responseJson: s.responseJson }),
    actorPersona: s.persona ?? 'owner_a',
    actorTenant: s.persona === 'member_b' ? 'tenant-b' : 'tenant-a',
    actorRole: 'owner',
  }
}

function facts(xs: readonly OracleExchangeLike[]): {
  all: readonly FactExchange[]
  of: (x: OracleExchangeLike) => FactExchange
} {
  const graph = buildOracleFactGraph(xs, [])
  return { all: graph.exchanges, of: x => graph.exchangesById.get(oracleFactId(x))! }
}

/** Mint id of `create` given optional earlier exchanges (the whole transcript is handed over, as callers do). */
function mint(create: Spec, earlier: readonly Spec[] = []): string | null {
  const c = ex(create)
  const g = facts([...earlier.map(ex), c])
  return extractServerMintedLocationId(g.of(c), g.all)
}

const CREATE: Spec = {
  id: 'create',
  seq: 5,
  path: '/api/resources',
  status: 201,
  location: `/api/resources/${MINTED}`,
}

describe('extractServerMintedLocationId: positives', () => {
  it('binds the child id of an empty-body 201 (absolute-path and absolute-URL Location)', () => {
    assert.equal(mint(CREATE), MINTED)
    assert.equal(mint({ ...CREATE, location: `${ORIGIN}/api/resources/${MINTED}` }), MINTED)
  })
  it('resolves a relative Location against the effective request URI (RFC 3986), not the bare origin', () => {
    assert.equal(mint({ ...CREATE, path: '/api/resources/', location: MINTED }), MINTED)
    // Without the trailing slash RFC 3986 resolves to the sibling `/api/<id>`: not a child, never bound.
    assert.equal(mint({ ...CREATE, location: MINTED }), null)
  })
  it('binds a 302 / 303 Post-Redirect-Get to a fresh child', () => {
    assert.equal(mint({ ...CREATE, status: 303 }), MINTED)
    assert.equal(mint({ ...CREATE, status: 302 }), MINTED)
  })
  it('binds only the trailing child, never the parent segment', () => {
    assert.equal(
      mint({ ...CREATE, path: '/orgs/org_7/items', location: '/orgs/org_7/items/itm_9' }),
      'itm_9',
    )
  })
})

describe('extractServerMintedLocationId: clean-twin rejections', () => {
  it('rejects a client-chosen id echoed by the create request (body, path, query, Slug header, encoded)', () => {
    assert.equal(
      mint({ ...CREATE, requestBody: JSON.stringify({ name: CANARY, id: MINTED }) }),
      null,
    )
    assert.equal(mint({ ...CREATE, requestBody: `name=${CANARY}&id=%39f8e7d6c5b4a` }), null)
    assert.equal(mint({ ...CREATE, requestBody: `name=${CANARY}&id=%25%33%39f8e7d6c5b4a` }), null)
    assert.equal(mint({ ...CREATE, path: `/api/resources?id=${MINTED}` }), null)
    assert.equal(mint({ ...CREATE, requestHeaders: { slug: MINTED } }), null)
    assert.equal(mint({ ...CREATE, requestHeaders: { slug: '%39f8e7d6c5b4a' } }), null)
    assert.equal(
      mint({
        ...CREATE,
        path: `/api/resources/${MINTED}`,
        location: `/api/resources/${MINTED}/${MINTED}`,
      }),
      null,
    )
  })
  it('rejects case-folded, JSON-escaped, HTML-escaped or opaque-binary reflections of the id', () => {
    assert.equal(
      mint({ ...CREATE, requestBody: JSON.stringify({ name: CANARY, tag: MINTED.toUpperCase() }) }),
      null,
    )
    assert.equal(
      mint({
        ...CREATE,
        requestBody: `name=${CANARY}&meta=%7B%22s%22%3A%22%5Cu0039f8e7d6c5b4a%22%7D`,
      }),
      null,
    )
    assert.equal(mint({ ...CREATE, requestHeaders: { 'x-meta': '&#57;f8e7d6c5b4a' } }), null)
    assert.equal(mint({ ...CREATE, requestHeaders: { 'x-meta': '&#x39;f8e7d6c5b4a' } }), null)
    assert.equal(
      mint({ ...CREATE, requestBody: `[binary sha256:${'a'.repeat(64)} bytes:12]` }),
      null,
    )
  })
  it('treats nested escape layers as an opaque sighting, in linear time on a target-controlled body', () => {
    const page = (body: string): Spec => ({
      id: 'page',
      seq: 1,
      method: 'GET',
      path: '/api/pages/home',
      status: 200,
      responseBody: body,
    })
    // Single escape layer still decodes and matches; a double layer is opaque and vetoes too (fail closed).
    assert.equal(mint(CREATE, [page(`<a href="/api/resources/%39f8e7d6c5b4a">x</a>`)]), null)
    assert.equal(mint(CREATE, [page(`<a href="/api/resources/%2539f8e7d6c5b4a">x</a>`)]), null)
    assert.equal(mint(CREATE, [page('<p>%41 &#66; plain</p>')]), MINTED)
    // R3-05 review: layer-by-layer decoding to a fixpoint was quadratic in `%252525...` (1 MB took minutes).
    const { cpuMs } = cpuTimed(() =>
      assert.equal(mint(CREATE, [page(`%${'25'.repeat(500_000)}`)]), null),
    )
    assert.ok(cpuMs < 2_000, `nested-escape custody scan must stay linear (${cpuMs}ms CPU)`)
  })
  it('rejects a Location carrying whitespace, control characters or backslashes', () => {
    assert.equal(mint({ ...CREATE, location: `/api/resources/9f8e\t7d6c5b4a` }), null)
    assert.equal(mint({ ...CREATE, location: `/api/resources/9f8e 7d6c5b4a` }), null)
    assert.equal(mint({ ...CREATE, location: `/api/resources\\${MINTED}` }), null)
  })
  it('rejects a redirect to an object that appeared earlier (first-appearance custody)', () => {
    const join: Spec = {
      id: 'join',
      seq: 5,
      path: '/teams/join',
      status: 302,
      location: '/teams/join/99',
    }
    const listed: Spec = {
      id: 'list',
      seq: 2,
      method: 'GET',
      path: '/teams',
      status: 200,
      responseJson: [{ id: 99 }],
      responseBody: '[{"id":99}]',
    }
    assert.equal(mint(join), '99')
    assert.equal(mint(join, [listed]), null)
    assert.equal(mint({ ...join, location: '/teams/99' }), null)
    // Seen earlier in any plane — a prior request path or a prior Location header — also vetoes.
    assert.equal(
      mint(CREATE, [
        {
          id: 'peek',
          seq: 1,
          method: 'GET',
          path: `/api/resources/${MINTED}`,
          status: 404,
          persona: 'member_b',
        },
      ]),
      null,
    )
    assert.equal(mint(CREATE, [{ ...CREATE, id: 'prior', seq: 3 }]), null)
    // An opaque binary earlier response body is unobserved: it counts as a sighting (fail closed).
    assert.equal(
      mint(CREATE, [
        {
          id: 'blob',
          seq: 1,
          method: 'GET',
          path: '/api/blobs',
          status: 200,
          responseBody: `[binary sha256:${'b'.repeat(64)} bytes:9]`,
        },
      ]),
      null,
    )
    // Later exchanges (readbacks, the probe) never veto.
    assert.equal(
      mint(CREATE, [
        { id: 'read', seq: 9, method: 'GET', path: `/api/resources/${MINTED}`, status: 200 },
      ]),
      MINTED,
    )
  })
  it('rejects a parent / FK Location with no trailing child, and deeper or query-bearing targets', () => {
    assert.equal(
      mint({ ...CREATE, path: '/orgs/org_7/items', location: '/orgs/org_7/items' }),
      null,
    )
    assert.equal(mint({ ...CREATE, path: '/orgs/org_7/items', location: '/orgs/org_7' }), null)
    assert.equal(mint({ ...CREATE, location: `/api/resources/${MINTED}/edit` }), null)
    assert.equal(mint({ ...CREATE, location: `/api/resources/${MINTED}?created=1` }), null)
    assert.equal(mint({ ...CREATE, location: `/api/resources/${MINTED}#x` }), null)
    assert.equal(mint({ ...CREATE, location: '/api/resources/a%2Fb' }), null)
  })
  it('rejects a cross-origin Location', () => {
    assert.equal(
      mint({ ...CREATE, location: `https://other.example/api/resources/${MINTED}` }),
      null,
    )
    assert.equal(mint({ ...CREATE, location: `//other.example/api/resources/${MINTED}` }), null)
  })
  it('rejects a login / SSO sink Location, for redirects and 201 alike', () => {
    assert.equal(mint({ ...CREATE, path: '/', status: 302, location: '/login' }), null)
    assert.equal(mint({ ...CREATE, path: '/', status: 201, location: '/login' }), null)
  })
  it('rejects every status except 201 / 302 / 303', () => {
    for (const status of [200, 202, 204, 301, 307, 308, 403, 404, 500])
      assert.equal(mint({ ...CREATE, status }), null, `status ${status}`)
  })
  it('rejects multiple, comma-folded, or empty Location headers', () => {
    // A duplicated header reaching the raw exchange unfolded (two casings) fails closed in the typed-outcome predicate.
    const raw = {
      status: 201,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/resources',
      responseHeaders: { location: `/api/resources/${MINTED}`, Location: '/api/resources/other' },
    }
    assert.equal(exchangeNamesCreatedLocation(raw), null)
    assert.equal(
      exchangeNamesCreatedLocation({
        ...raw,
        responseHeaders: { Location: `/api/resources/${MINTED}` },
      })?.target.pathname,
      `/api/resources/${MINTED}`,
    )
    assert.equal(
      mint({ ...CREATE, location: `/api/resources/${MINTED}, /api/resources/other` }),
      null,
    )
    assert.equal(mint({ ...CREATE, location: '' }), null)
    assert.equal(mint({ ...CREATE, location: undefined }), null)
  })
  it('rejects reads and typed denials', () => {
    assert.equal(mint({ ...CREATE, method: 'GET' }), null)
    assert.equal(
      mint({
        ...CREATE,
        responseJson: { error: 'forbidden' },
        responseBody: '{"error":"forbidden"}',
      }),
      null,
    )
  })
})

describe('createdObjectIdForProbe: Location fallback wiring', () => {
  const probe = (path: string): OracleExchangeLike =>
    ex({
      id: 'probe',
      seq: 8,
      method: 'GET',
      path,
      status: 200,
      persona: 'member_b',
      requestBody: '',
    })
  const bind = (create: Spec, probePath: string): string | null => {
    const c = ex(create),
      p = probe(probePath)
    const g = facts([c, p])
    return createdObjectIdForProbe(g.of(c), p, g.of(p), CANARY, g.all)
  }
  it('binds the Location id of an empty-body create the probe addresses', () => {
    assert.equal(bind(CREATE, `/api/resources/${MINTED}`), MINTED)
    assert.equal(bind({ ...CREATE, status: 303 }, `/api/resources/${MINTED}`), MINTED)
  })
  it('never consults Location for a JSON body, and never binds a canary-echoing body', () => {
    assert.equal(
      bind(
        { ...CREATE, responseJson: { ok: true }, responseBody: '{"ok":true}' },
        `/api/resources/${MINTED}`,
      ),
      null,
    )
    assert.equal(
      bind({ ...CREATE, responseBody: `<p>${CANARY}</p>` }, `/api/resources/${MINTED}`),
      null,
    )
    assert.equal(bind(CREATE, '/api/resources/other'), null)
  })
})

describe('exchangeIsPostRedirectGet stays intact', () => {
  it('still folds a same-origin 303 as a PRG and a 201 as not', () => {
    const g = facts([ex({ ...CREATE, status: 303 }), ex({ ...CREATE, id: 'c2', seq: 6 })])
    assert.equal(exchangeIsPostRedirectGet(g.all[0]!), true)
    assert.equal(exchangeIsPostRedirectGet(g.all[1]!), false)
  })
})

describe('evaluateTenancyCanary: Location-named victim object (read mode)', () => {
  const LOC_ID = 'r7Kq2mXv9pLw'
  const verdict = (o: {
    slug?: boolean
    seenBefore?: boolean
    probeId?: string
    probeJson?: unknown
  }): string | null => {
    const setup = ex({
      ...CREATE,
      id: 'setup',
      seq: 2,
      location: `/api/items/${LOC_ID}`,
      path: '/api/items',
      ...(o.slug ? { requestHeaders: { slug: LOC_ID } } : {}),
    })
    const probe = ex({
      id: 'prb',
      seq: 3,
      method: 'GET',
      path: `/api/items/${LOC_ID}`,
      status: 200,
      persona: 'member_b',
      requestBody: '',
      responseJson: o.probeJson ?? { id: o.probeId ?? LOC_ID, tenant_id: 'tenant-a', name: CANARY },
    })
    const anon = {
      ...ex({
        id: 'anon',
        seq: 4,
        method: 'GET',
        path: `/api/items/${LOC_ID}`,
        status: 401,
        requestBody: '',
        responseJson: { error: 'unauthorized' },
      }),
      requestHeaders: {},
      actorPersona: null,
      actorTenant: null,
      actorRole: null,
    }
    const list = ex({
      id: 'list',
      seq: 1,
      method: 'GET',
      path: '/api/items',
      status: 200,
      requestBody: '',
      responseJson: [{ id: LOC_ID }],
    })
    const r = evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: o.seenBefore ? [list, anon] : [anon],
    })
    return r.confirmed ? null : r.rejectedBy
  }
  it('confirms a cross-tenant read of a server-minted Location-named object', () => {
    assert.equal(verdict({}), null)
  })
  it('rejects a fresh static view segment whose probed record is not the Location-named object', () => {
    assert.equal(verdict({ probeId: 'p_9Lx2Vb7c' }), 'victim_object_binding_missing')
    // A view labeled with the segment whose canary sits only on a listed / embedded record never binds.
    for (const probeJson of [
      { id: LOC_ID, posts: [{ id: 'p_7Qm4Zt2w', tenant_id: 'tenant-a', name: CANARY }] },
      { id: LOC_ID, top: { id: 'p_x1', name: CANARY } },
      { id: LOC_ID, posts: [{ name: CANARY }] },
    ])
      assert.equal(
        verdict({ probeJson }),
        'victim_object_binding_missing',
        JSON.stringify(probeJson),
      )
  })
  it('rejects a client-chosen or already-seen Location id as an unbound victim object', () => {
    assert.equal(verdict({ slug: true }), 'victim_object_binding_missing')
    assert.equal(verdict({ seenBefore: true }), 'victim_object_binding_missing')
  })
})
