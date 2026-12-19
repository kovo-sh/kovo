/**
 * `tenancy_canary` PRG sibling-create first-appearance custody @kernel (Wave 2C-v2).
 *
 * A create action beside its collection's members (`POST /en/123/lead/add/ -> 302 /en/123/lead/3/change/`) scopes the
 * earlier-mention veto to the same collection's member paths: a version string (`CPython/3.12.16`), a form option value or
 * another collection's member (`/userprofile/3/`) never vetoes, while an earlier `/lead/3` (absolute, relative or escaped
 * target, request path) or a client-sent `3` still does. Other shapes keep their custody unchanged.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  ANY_PLANE_SCOPE,
  POST_CHILD_SCOPE,
  extractPrgRedirectId,
  prgIdScope,
} from '../src/server/kernel/oracles/tenancy-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const CANARY = 'kovo_tc_2a7d4f1c9e6b4830a5d2c7f1e9b3a648'
const SERVER = { server: 'WSGIServer/0.2 CPython/3.12.16' }

interface Spec {
  readonly id: string
  readonly seq: number
  readonly method?: string
  readonly path: string
  readonly status?: number
  readonly form?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly json?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  const q = s.path.split('?')[1]
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    ...(q ? { query: Object.fromEntries(new URLSearchParams(q)) } : {}),
    requestHeaders: {
      cookie: 'sessionid=owner',
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    status: s.status ?? 200,
    responseHeaders: {
      'content-type': s.json ? 'application/json' : 'text/html; charset=utf-8',
      ...SERVER,
      ...s.headers,
    },
    responseBody: s.json ?? s.html ?? '',
    actorPersona: 'principal_b',
    actorTenant: 'tenant-b',
    actorRole: 'owner',
    credentialFingerprint: 'fp-b0',
  }
}
const ADD_FORM: Spec = {
  id: 'form',
  seq: 1,
  path: '/en/123/lead/add/',
  html:
    '<a href="/en/123/userprofile/3/change/">Profile</a><form method="post">' +
    '<select name="stage"><option value="3">Stage 3</option></select></form>',
}
function prgId(path: string, loc: string, earlier: readonly Spec[] = [ADD_FORM]): string | null {
  const create: Spec = {
    id: 'setup',
    seq: 10,
    method: 'POST',
    path,
    status: 302,
    form: `title=${CANARY}`,
    headers: { location: loc },
  }
  const all = [...earlier.map(ex), ex(create)]
  const g = buildOracleFactGraph(all, [])
  return (
    extractPrgRedirectId(g.exchangesById.get(oracleFactId(all.at(-1)!))!, g.exchanges)?.id ?? null
  )
}
const earlierPage = (id: string, path: string, html: string): Spec => ({ id, seq: 2, path, html })

describe('prgIdScope', () => {
  const segs = (p: string) => p.split('/').filter(Boolean)
  it('classifies the Location id position against the POST path', () => {
    assert.deepEqual(prgIdScope('/en/123/lead/add/', segs('/en/123/lead/3/change/'), 3), {
      kind: 'sibling_create',
      collection: 'lead',
    })
    assert.equal(prgIdScope('/items/', segs('/items/100/'), 1), POST_CHILD_SCOPE)
    // A different parent, a digit-bearing leaf or collection, a root leaf, or a deeper POST path is not a sibling create.
    assert.equal(
      prgIdScope('/en/123/lead/add/', segs('/en/123/userprofile/3/change/'), 3),
      ANY_PLANE_SCOPE,
    )
    assert.equal(prgIdScope('/items/v2/', segs('/items/3/'), 1), ANY_PLANE_SCOPE)
    assert.equal(prgIdScope('/tenants/7/add', segs('/tenants/7/9'), 2), ANY_PLANE_SCOPE)
    assert.equal(prgIdScope('/add', segs('/3'), 0), ANY_PLANE_SCOPE)
    assert.equal(prgIdScope('/lead/add/form', segs('/lead/3/change'), 1), ANY_PLANE_SCOPE)
  })
})

describe('sibling-create PRG id custody', () => {
  it('binds a fresh sibling id despite out-of-collection mentions of the same token', () => {
    assert.equal(prgId('/en/123/lead/add/', '/en/123/lead/3/change/'), '3')
    const otherMember = earlierPage('profile', '/en/123/userprofile/3/change/', '<p>Profile 3</p>')
    assert.equal(prgId('/en/123/lead/add/', '/en/123/lead/3/change/', [ADD_FORM, otherMember]), '3')
  })
  it('vetoes an id already addressed as a member of the same collection', () => {
    const vetoes: readonly Spec[] = [
      earlierPage('abs', '/en/123/lead/', '<a href="/en/123/lead/3/change/">Lead</a>'),
      earlierPage('rel', '/en/123/lead/', '<a href="3/change/">Lead</a>'),
      earlierPage('dotdot', '/en/123/lead/9/change/', '<a href="../../3/change/">Lead</a>'),
      earlierPage('escaped', '/en/123/lead/', '<a href="&#51;/change/">Lead</a>'),
      earlierPage('script', '/en/123/', '<script>go("/en/123/lead/3/change/")</script>'),
      { id: 'req', seq: 2, path: '/en/123/lead/3/change/', html: '<p>Lead</p>' },
      {
        id: 'loc',
        seq: 2,
        method: 'POST',
        path: '/en/123/lead/',
        status: 302,
        form: 'a=b',
        headers: { location: '3/' },
      },
    ]
    for (const v of vetoes)
      assert.equal(prgId('/en/123/lead/add/', '/en/123/lead/3/change/', [ADD_FORM, v]), null, v.id)
  })
  it('vetoes an id an earlier client request already sent', () => {
    const body: Spec = {
      id: 'deal',
      seq: 2,
      method: 'POST',
      path: '/en/123/deal/',
      status: 200,
      form: 'lead=3',
    }
    const query: Spec = { id: 'q', seq: 2, path: '/en/123/deal/?lead=3', html: '<p>Deals</p>' }
    assert.equal(prgId('/en/123/lead/add/', '/en/123/lead/3/change/', [ADD_FORM, body]), null)
    assert.equal(prgId('/en/123/lead/add/', '/en/123/lead/3/change/', [ADD_FORM, query]), null)
  })
  it('keeps every other create shape on its prior custody', () => {
    // POST into the id's own path, or a redirect into another collection, never binds as a sibling create.
    assert.equal(prgId('/items/3/update', '/items/3'), null)
    assert.equal(prgId('/leads/create', '/profiles/3'), null)
    // A non-sibling shape still scans every earlier plane: the server header alone vetoes.
    assert.equal(prgId('/en/123/lead/add/', '/en/123/userprofile/3/change/'), null)
    // A sibling redirect to an already-linked member still rejects.
    const items = earlierPage('items', '/items', '<a href="/items/3">Item</a>')
    assert.equal(prgId('/items/edit', '/items/3', []), '3')
    assert.equal(prgId('/items/edit', '/items/3', [items]), null)
  })
  it('C60-9FFACEE131: vetoes a static POST leaf redirecting to an id an earlier JSON read listed', () => {
    const listing = (json: string): Spec => ({ id: 'api', seq: 2, path: '/api/teams', json })
    // An existing team seen only as a JSON id (number, string, nested URL) is never re-credited as freshly created.
    for (const json of [
      '{"teams":[{"id":99,"name":"Ops"}]}',
      '[{"id":"99"}]',
      '{"next":"/api/teams/99"}',
    ]) {
      assert.equal(prgId('/teams/join', '/teams/99/', [listing(json)]), null, json)
      assert.equal(
        prgId('/en/123/lead/add/', '/en/123/lead/99/change/', [listing(json)]),
        null,
        json,
      )
    }
  })
  it('C60-9FFACEE131: still binds a freshly minted collection create beside unrelated JSON ids', () => {
    const listing: Spec = {
      id: 'api',
      seq: 2,
      path: '/api/teams',
      json: '{"teams":[{"id":98},{"id":990}]}',
    }
    assert.equal(prgId('/teams/join', '/teams/99/', [listing]), '99')
    assert.equal(prgId('/en/123/lead/add/', '/en/123/lead/3/change/', [ADD_FORM, listing]), '3')
    assert.equal(prgId('/items/', '/items/100/', [listing]), '100')
    // A JSON read recorded after the create never vetoes it.
    assert.equal(
      prgId('/teams/join', '/teams/99/', [{ ...listing, seq: 20, json: '{"id":99}' }]),
      '99',
    )
  })
})
