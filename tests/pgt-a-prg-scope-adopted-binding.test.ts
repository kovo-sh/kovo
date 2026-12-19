/**
 * `tenancy_canary` server-rendered PRG object binding @kernel (PGT-A-PRG-SCOPE-ADOPTED-BINDING).
 *
 * Vulnerable cases confirm: a PRG redirect below an id-bearing `POST` prefix (fresh-segment diff), a whole-suffix query id
 * token (`q=id4`), an attested parent-scope swap between two server-minted principal scopes, and the server-minted created id
 * carried by one query parameter of another all-static route (cross-surface). Clean twins (pre-existing redirect id, two fresh
 * ids, scope or id sighted by the other principal, unattested or third-principal scope, canary-echoing baseline, anonymous
 * canary, no scoped audience) reject.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { extractPrgRedirectId } from '../src/server/kernel/oracles/tenancy-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_4c7e1a9d3b6f48a2c0e5d8b1f7a3c962'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
const THIRD = { persona: 'principal_c', tenant: 'tenant-c' }
type Actor = typeof OWNER | null

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly status?: number
  readonly form?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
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
      ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    status: s.status ?? 200,
    responseHeaders: {
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor ? 'owner' : null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
const page = (title: string): string =>
  `<html><body><h1>Item</h1><form><input name="title" value="${title}"></form></body></html>`
const LOGIN = { status: 302, headers: { location: '/login/' } }
const create = (loc: string, path: string, o: Partial<Spec> = {}): Spec => ({
  id: 'setup',
  seq: 10,
  actor: OWNER,
  method: 'POST',
  path,
  status: 302,
  form: `title=${CANARY}`,
  headers: { location: loc, 'set-cookie': 'sessionid=r1; HttpOnly' },
  fp: 'fp-b0',
  ...o,
})
/** A canary-free PRG create by `actor` (a parent scope minted by the server). */
const scope = (id: string, seq: number, actor: Actor, loc: string): Spec => ({
  id,
  seq,
  actor,
  method: 'POST',
  path: '/projects/new',
  status: 302,
  form: 'name=team',
  headers: { location: loc },
  fp: actor === OWNER ? 'fp-b0' : undefined,
})
const own = (id: string, seq: number, path: string, html: string): Spec => ({
  id,
  seq,
  actor: OWNER,
  path,
  html,
  fp: 'fp-b1',
})
const thirdDenied = (path: string): Spec => ({
  id: 'third',
  seq: 35,
  actor: THIRD,
  path,
  status: 403,
  html: '<p>Forbidden</p>',
})

interface ReadRound {
  readonly setup: Spec
  readonly owner: readonly Spec[]
  readonly probe: Partial<Spec> & { readonly path: string }
  readonly baseline?: Spec
  readonly controls?: readonly Spec[]
  readonly anon?: Partial<Spec>
  readonly earlier?: readonly Spec[]
}
function readVerdict(r: ReadRound): string {
  const probe = ex({ id: 'prb', seq: 30, actor: PROBER, html: page(CANARY), ...r.probe })
  const anon = ex({ id: 'anon', seq: 40, actor: null, path: probe.path, ...LOGIN, ...r.anon })
  const setup = ex(r.setup),
    controls = (r.controls ?? []).map(ex),
    baseline = r.baseline ? ex(r.baseline) : undefined
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    ...(baseline ? { attackerBaselineExchange: baseline } : {}),
    probeExchange: probe,
    controlExchanges: controls,
    anonExchanges: [anon],
    transcript: [
      ...(r.earlier ?? []).map(ex),
      setup,
      ...r.owner.map(ex),
      ...(baseline ? [baseline] : []),
      ...controls,
      anon,
    ],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const UNBOUND = 'victim_object_binding_missing'
const UNSCOPED = 'collection_audience_unscoped'

/** `extractPrgRedirectId` over a lone owner `POST path -> 302 loc` after `earlier`. */
function prgId(path: string, loc: string, earlier: readonly Spec[] = []) {
  const all = [...earlier.map(ex), ex(create(loc, path))]
  const g = buildOracleFactGraph(all, [])
  return extractPrgRedirectId(g.exchangesById.get(oracleFactId(all.at(-1)!))!, g.exchanges)
}

// 1: POST /en/123/items -> 302 /en/123/items/9876 (an id-bearing POST prefix is inherited scope).
const prefixRound = (loc: string, o: Partial<ReadRound> = {}): ReadRound => ({
  setup: create(loc, '/en/123/items'),
  owner: [own('follow', 11, loc, page(CANARY)), own('readback', 12, loc, page(CANARY))],
  probe: { path: loc },
  ...o,
})
describe('PRG fresh-segment diff against the POST path', () => {
  it('binds the one fresh segment below an id-bearing POST prefix', () => {
    assert.equal(readVerdict(prefixRound('/en/123/items/9876')), 'confirmed')
    assert.deepEqual(prgId('/en/123/items', '/en/123/items/9876'), {
      id: '9876',
      segments: ['en', '123', 'items', '9876'],
      index: 3,
    })
    assert.equal(prgId('/v1/items', '/v1/items/42')?.id, '42')
    assert.equal(prgId('/parent/10/child/', '/parent/10/child/77/')?.id, '77')
  })
  it('a redirect to a pre-existing id (linked before the create) rejects', () => {
    const earlier = [
      {
        ...own('browse', 2, '/en/123/items/', '<a href="/en/123/items/1/">Shared</a>'),
        fp: 'fp-b0',
      },
    ]
    assert.equal(readVerdict(prefixRound('/en/123/items/1', { earlier })), UNBOUND)
  })
  it('two fresh digit segments, a re-placed POST id or no fresh segment rejects', () => {
    assert.equal(readVerdict(prefixRound('/en/123/items/9876/55')), UNBOUND)
    assert.equal(prgId('/en/123/items', '/en/123/items/9876/55'), null)
    assert.equal(prgId('/a/1/b', '/c/1/d/9'), null)
    assert.equal(prgId('/teams/5/join', '/teams/5/'), null)
    assert.equal(prgId('/en/123/items', '/en/124/items/9876'), null)
  })
})

// 1c + whole-suffix token: Location /tenant-b/items/4; the prober's canary-free same-route baseline precedes the probe.
const listRound = (probePath: string, basePath: string, o: Partial<ReadRound> = {}): ReadRound => ({
  setup: create('/tenant-b/items/4', '/tenant-b/items/new'),
  owner: [
    own('follow', 11, '/tenant-b/items/4', page(CANARY)),
    own('readback', 12, '/tenant-b/items/4', page(CANARY)),
  ],
  baseline: { id: 'base', seq: 20, actor: PROBER, path: basePath, html: page('') },
  probe: { path: probePath },
  controls: [thirdDenied(probePath)],
  ...o,
})
describe('whole-suffix query id token', () => {
  const add = '/tenant-a/items/add'
  it('a letter-prefixed token carrying exactly the created id binds', () => {
    assert.equal(readVerdict(listRound(`${add}?q=id4`, add)), 'confirmed')
  })
  it('a digit-extended token (14, 40, id44) or a baseline already naming the id never binds', () => {
    for (const q of ['14', '40', 'id44', '4id4'])
      assert.equal(readVerdict(listRound(`${add}?q=${q}`, add)), UNBOUND, q)
    assert.equal(readVerdict(listRound(`${add}?q=id4`, `${add}?q=id4+old`)), UNBOUND)
  })
})

// 3: owner scope /projects/77 and prober scope /projects/55 are both server-minted PRG creates of each principal.
const scopes = [
  scope('own_scope', 2, OWNER, '/projects/77'),
  scope('prb_scope', 5, PROBER, '/projects/55'),
]
const swapRound = (probePath: string, extra: readonly Spec[] = []): ReadRound => ({
  earlier: [...scopes, ...extra],
  setup: create('/projects/77/items/4', '/projects/77/items/new'),
  owner: [
    own('follow', 11, '/projects/77/items/4', page(CANARY)),
    own('readback', 12, '/projects/77/items/4', page(CANARY)),
  ],
  probe: { path: probePath },
})
describe('attested parent-scope swap', () => {
  it('the created object read under the prober own server-minted scope binds', () => {
    assert.equal(readVerdict(swapRound('/projects/55/items/4')), 'confirmed')
    assert.equal(readVerdict(swapRound('/projects/77/items/4')), 'confirmed')
  })
  it('an unattested or third-principal scope never swaps', () => {
    assert.equal(readVerdict(swapRound('/projects/56/items/4')), UNBOUND)
    const third = scope('third_scope', 6, THIRD, '/projects/66')
    assert.equal(readVerdict(swapRound('/projects/66/items/4', [third])), UNBOUND)
  })
  it('a scope the owner also named (joined / shared) never swaps', () => {
    const joined = { ...own('joined', 7, '/projects/55', '<p>team</p>'), fp: 'fp-b0' }
    assert.equal(readVerdict(swapRound('/projects/55/items/4', [joined])), UNBOUND)
  })
  it('the prober saw the same item id under its own scope (per-scope counter) never binds', () => {
    const mine: Spec = {
      id: 'mine',
      seq: 20,
      actor: PROBER,
      path: '/projects/55/items/4',
      html: page('m'),
    }
    assert.equal(
      readVerdict({ ...swapRound('/projects/55/items/4'), owner: [...swapRound('').owner, mine] }),
      UNBOUND,
    )
  })
})

// 4: the server-minted created id 4 passed in one query parameter on another all-static route.
describe('cross-surface created id in a query parameter', () => {
  const other = '/distributions/new'
  const cross = `${other}?request_id=4`
  it('binds against a canary-free same-route baseline, scoped by a third-tenant denial', () => {
    assert.equal(readVerdict(listRound(cross, other)), 'confirmed')
  })
  it('a baseline already echoing the canary never binds', () => {
    const leaky: Spec = { id: 'base', seq: 20, actor: PROBER, path: other, html: page(CANARY) }
    assert.equal(readVerdict(listRound(cross, other, { baseline: leaky })), UNBOUND)
  })
  it('an anonymous request served the canary rejects', () => {
    const anon = { status: 200, html: page(CANARY), headers: {} }
    assert.equal(readVerdict(listRound(cross, other, { anon })), 'public_route_or_anon_canary_leak')
  })
  it('no scoped audience, a prober sighting of the id or an id-bearing route never binds', () => {
    assert.equal(readVerdict(listRound(cross, other, { controls: [] })), UNSCOPED)
    const seen: Spec = {
      id: 'seen',
      seq: 15,
      actor: PROBER,
      path: '/tenant-a/items/4',
      html: page('m'),
    }
    assert.equal(readVerdict(listRound(cross, other, { earlier: [seen] })), UNBOUND)
    assert.equal(
      readVerdict(listRound('/distributions/9/new?request_id=4', '/distributions/9/new')),
      UNBOUND,
    )
  })
})
