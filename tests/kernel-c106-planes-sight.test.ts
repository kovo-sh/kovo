/**
 * @kernel
 * C106 W0 (k2 planes + header-aware first sight): the syntactic `key:scalar` query-filter codec and its verdict-neutral
 * query slot, the HTML start-tag attribute plane, the response URI slot (`Location` / attribute URL, origin authority
 * dropped), the header-aware `firstSight` (every `Location` value, JSON body + `Location` dedup, `Location` /
 * `html_attr` mints only on a non-safe create or a verified owner chain). Every rejecting arm
 * has a clean twin that still mints / confirms, so each guard is exact rather than a blanket refusal; the three
 * `r305-c106-planes-*` parity corpus pins reject through `evaluateTenancyCanary` and their twins confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { victimPrivateObjectHandle } from '../src/server/kernel/support/entity-handle.ts'
import {
  firstSight,
  type SightingExchange,
  type ValueProvenance,
} from '../src/server/kernel/support/first-sight.ts'
import { decodeHtmlAttrPlane } from '../src/server/kernel/support/html-attr-planes.ts'
import {
  extractRequestAddressSurface,
  objectScopeAdmits,
  touchOf,
} from '../src/server/kernel/support/object-address.ts'
import {
  decodeAddressPlanes,
  foldRequestHeaders,
  htmlAttrAddressSlots,
  responseUriLocal,
  responseUriSlot,
  type AddressRequest,
} from '../src/server/kernel/support/object-address-planes.ts'
import {
  addressSlotsOf,
  selectorKey,
  type QueryPkFact,
} from '../src/server/kernel/support/object-binding-selector-custody.ts'
import { parseQueryFilterTerm } from '../src/server/protocol/query-filter-term.ts'

const getReq = (target: string, method = 'GET'): AddressRequest => ({
  method,
  target,
  headers: foldRequestHeaders({}),
  attestedAuthHeaders: [],
  body: null,
})

test('query-filter codec: exactly one syntactic key:scalar term, everything else is not_term', () => {
  assert.deepEqual(parseQueryFilterTerm('owner:42'), { kind: 'term', key: 'owner', scalar: '42' })
  assert.deepEqual(parseQueryFilterTerm('_k.v-1:a~b_c'), {
    kind: 'term',
    key: '_k.v-1',
    scalar: 'a~b_c',
  })
  for (const v of [
    '42',
    ':42',
    'owner:',
    'a:b:c',
    '12:30',
    'owner:4 2',
    'owner:"42"',
    'owner:42,43',
    'owner:>42',
    'http://x',
    'ownér:42',
    'owner:42 status:open',
  ])
    assert.deepEqual(parseQueryFilterTerm(v), { kind: 'not_term' }, v)
})

test('query-filter slot sits beside the whole value and leaves every touch polarity unchanged', () => {
  const planes = decodeAddressPlanes(getReq('/api/items?filter=Owner:Rec42&page=2'), () => false)
  assert.equal(planes.kind, 'decoded')
  if (planes.kind !== 'decoded') return
  assert.deepEqual(
    planes.slots.filter(s => s.carrier.plane === 'query'),
    [
      {
        carrier: { plane: 'query', foldedKey: 'filter' },
        folded: 'owner:rec42',
        exact: 'Owner:Rec42',
        valueType: 'text',
      },
      {
        carrier: { plane: 'query', foldedKey: 'filter', filterKey: 'owner' },
        folded: 'rec42',
        exact: 'Rec42',
        valueType: 'text',
      },
      {
        carrier: { plane: 'query', foldedKey: 'page' },
        folded: '2',
        exact: '2',
        valueType: 'text',
      },
    ],
  )
  const touch = (target: string) =>
    touchOf(extractRequestAddressSurface(getReq(target)), victimPrivateObjectHandle('rec42'))
  // A filter term is a selection, never the exact target: no credit; the veto stands (as for an embedded value).
  const filtered = touch('/api/items?filter=owner:rec42')
  assert.equal(objectScopeAdmits(filtered, 'credit'), false)
  assert.equal(objectScopeAdmits(filtered, 'veto'), true)
  // Clean twin: the whole-value query slot still credits as the sole exact target.
  assert.equal(objectScopeAdmits(touch('/api/items?ref=rec42'), 'credit'), true)
  // A form body never yields a filter term (query plane only).
  const form = decodeAddressPlanes(
    {
      ...getReq('/api/items', 'POST'),
      headers: foldRequestHeaders({ 'content-type': 'application/x-www-form-urlencoded' }),
      body: 'filter=owner:rec42',
    },
    () => false,
  )
  assert.ok(form.kind === 'decoded' && form.slots.every(s => !('filterKey' in s.carrier)))
})

test('PGT-VOBM-1 query pk never binds a pk inside a filter term; the whole-value twin binds', () => {
  const fact = (pathAndQuery: string): QueryPkFact => ({
    origin: 'http://127.0.0.1:4411',
    pathAndQuery,
    isReadOperation: true,
  })
  const planes = (f: QueryPkFact) =>
    addressSlotsOf({
      method: 'GET',
      target: f.pathAndQuery,
      headers: foldRequestHeaders({}),
      attestedAuthHeaders: [],
      body: null,
    })
  const term = fact('/items/search?filter=record:7319')
  assert.equal(selectorKey(term, term, '7319', planes), null)
  const whole = fact('/items/search?record=7319')
  assert.equal(
    selectorKey(whole, whole, '7319', planes),
    JSON.stringify({ plane: 'query', foldedKey: 'record' }),
  )
})

test('HTML attribute plane: quoted, unquoted and valueless attributes in order; ambiguous shapes are undecidable', () => {
  const page =
    '<!doctype html><!-- <a href="/x/hidden"> --><p>a < b</p>' +
    '<a class=nav href="/records/rec_1">One</a><input disabled value=\'7\'/></p><img src=/i/2.png>'
  assert.deepEqual(decodeHtmlAttrPlane(page), {
    kind: 'decoded',
    attrs: [
      { tag: 'a', name: 'class', value: 'nav' },
      { tag: 'a', name: 'href', value: '/records/rec_1' },
      { tag: 'input', name: 'value', value: '7' },
      { tag: 'img', name: 'src', value: '/i/2.png' },
    ],
  })
  for (const bad of [
    '<a href="/x>',
    '<a href=/x',
    '<!-- open',
    '<a =x>',
    '<a href=>',
    '<a href="/x"title="y">',
    '<a href=/x"y>',
  ])
    assert.deepEqual(decodeHtmlAttrPlane(bad), { kind: 'undecidable' }, bad)
})

test('response URI slots: authority dropped, terminal segment folded, references and separators never slot', () => {
  assert.equal(responseUriLocal('http://127.0.0.1:4242/a/b?q=1'), '/a/b?q=1')
  assert.equal(responseUriLocal('//cdn.example:4242/a'), '/a')
  assert.equal(responseUriLocal('https://h.example'), '')
  assert.equal(responseUriLocal('/next?u=http://h/x'), '/next?u=http://h/x')
  assert.equal(responseUriSlot('https://h.example:8080/api/Items/Rec_9/?x=1#f'), 'rec_9')
  assert.equal(responseUriSlot('https://h.example:4242'), null)
  assert.equal(responseUriSlot('/a/b%2Fc'), null)
  assert.equal(responseUriSlot('/a/%E0%A4'), null)
  assert.deepEqual(htmlAttrAddressSlots('<a href="/records/Rec_1" data-k="Rec_1&amp;x">'), [
    '/records/rec_1',
    'rec_1',
  ])
  assert.equal(htmlAttrAddressSlots('<a href="/x'), null)
})

// ---------------------------------------------------------------------------------------------------------------
// Header-aware first sight over a sealed view WITH a recorded wire carrier (request + response header planes).
// ---------------------------------------------------------------------------------------------------------------
const VAL = 'rec_q7m2x9'
interface Arm {
  readonly id: string
  readonly principal: string | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body: string
  readonly location?: readonly string[]
}
const arm = (
  id: string,
  principal: string | null,
  method: string,
  target: string,
  status: number,
  body: unknown,
  location: readonly string[] = [],
): Arm => ({
  id,
  principal,
  method,
  target,
  status,
  body: typeof body === 'string' ? body : JSON.stringify(body),
  location,
})
const EPOCH = { id: 'c106-epoch' }
function sightOf(
  arms: readonly Arm[],
  observer: string,
  value = VAL,
): { p: ValueProvenance; refs: AttestedExchangeRef[] } {
  const inputs: SealInput[] = arms.map((a, i) => ({
    exchangeId: a.id,
    epoch: EPOCH,
    seq: i + 1,
    sent: i * 10 + 1,
    done: i * 10 + 5,
    target: a.target,
    status: a.status,
    responseBody: {
      kind: 'raw_wire',
      text: a.body,
      wireBytes: Buffer.byteLength(a.body),
      declaredBytes: null,
      captureTruncated: false,
    },
    request: {
      origin: 'http://127.0.0.1:4411',
      method: a.method,
      headers: {},
      attestedAuthHeaders: [],
      body: null,
    },
    wire: {
      requestHeaders: [],
      responseHeaders: (a.location ?? []).map(v => ['Location', v] as const),
    },
  }))
  const view = sealLiveEvidenceView(inputs)
  const ledger: SightingExchange[] = arms.map(a => {
    const ref = view.ref(a.id)
    assert.ok(!('kind' in ref), a.id)
    return { ref, principal: a.principal, request: getReq(a.target, a.method) }
  })
  return { p: firstSight(view, value, ledger, observer), refs: ledger.map(l => l.ref) }
}
const minted = (
  r: { p: ValueProvenance; refs: AttestedExchangeRef[] },
  at: number,
  owner: string,
) => {
  assert.equal(r.p.kind, 'server_minted', JSON.stringify(r.p))
  assert.ok(r.p.kind === 'server_minted' && r.p.at === r.refs[at] && r.p.owner === owner)
}
const unslotted = { kind: 'unplaceable', why: 'unslotted' }

test('first sight: one JSON leaf + its Location terminal is ONE slot; a second leaf or mention still collides', () => {
  const create = (body: unknown, loc: string) =>
    sightOf([arm('mk', 'alice', 'POST', '/api/items', 201, body, [loc])], 'mallory')
  minted(create({ id: VAL, title: 't' }, `/api/items/${VAL}`), 0, 'alice')
  minted(create({ id: VAL }, `http://127.0.0.1:${4411}/api/items/${VAL}/`), 0, 'alice')
  assert.deepEqual(create({ id: VAL, ref: VAL }, `/api/items/${VAL}`).p, {
    kind: 'value_collision',
    reason: 'multi_slot',
  })
  assert.deepEqual(create({ id: VAL }, `/api/items/${VAL}/edit`).p, {
    kind: 'value_collision',
    reason: 'multi_slot',
  })
  assert.deepEqual(create({ id: VAL }, `/api/items/${VAL}?dup=${VAL}`).p, {
    kind: 'value_collision',
    reason: 'multi_slot',
  })
})

test('first sight: a Location-only sighting mints on a non-safe create, never on a safe read or a refused write', () => {
  minted(
    sightOf([arm('mk', 'alice', 'POST', '/items', 302, '', [`/items/${VAL}`])], 'mallory'),
    0,
    'alice',
  )
  const read = sightOf(
    [arm('rd', 'alice', 'GET', '/items/latest', 302, '', [`/items/${VAL}`])],
    'mallory',
  )
  assert.deepEqual(read.p, unslotted)
  const refused = sightOf(
    [arm('mk', 'alice', 'POST', '/items', 422, '', [`/items/${VAL}`])],
    'mallory',
  )
  assert.deepEqual(refused.p, unslotted)
  // Two Location lines, or the value in a Location query, is never one exact slot.
  assert.deepEqual(
    sightOf(
      [arm('mk', 'alice', 'POST', '/items', 302, '', [`/items/${VAL}`, `/items/${VAL}`])],
      'mallory',
    ).p,
    { kind: 'value_collision', reason: 'multi_slot' },
  )
  assert.deepEqual(
    sightOf([arm('mk', 'alice', 'POST', '/items', 302, '', [`/items?id=${VAL}`])], 'mallory').p,
    unslotted,
  )
  // The authority never sights: a host port spelling the value is unsighted.
  assert.deepEqual(
    sightOf(
      [arm('rd', 'alice', 'GET', '/a', 302, '', ['http://127.0.0.1:4242/home'])],
      'mallory',
      '4242',
    ).p,
    { kind: 'unsighted' },
  )
})

test('first sight veto polarity: Location sightings count toward public and multi_principal across exchanges', () => {
  const mint = arm('mk', 'alice', 'POST', '/api/items', 201, { id: VAL })
  const anonRedirect = arm('pub', null, 'GET', '/share', 302, '', [`/api/items/${VAL}`])
  const pub = sightOf([mint, anonRedirect], 'mallory')
  assert.equal(pub.p.kind, 'public')
  assert.ok(pub.p.kind === 'public' && pub.p.at === pub.refs[1])
  const otherRedirect = arm('bob', 'bob', 'GET', '/share', 302, '', [`/api/items/${VAL}`])
  assert.deepEqual(sightOf([mint, otherRedirect], 'mallory').p, {
    kind: 'value_collision',
    reason: 'multi_principal',
  })
  // Clean twin: a Location naming another id leaves the mint intact.
  minted(
    sightOf([mint, { ...otherRedirect, location: ['/api/items/rec_other'] }], 'mallory'),
    0,
    'alice',
  )
})

test('first sight: an HTML attribute slot mints on a non-safe create; a GET page, a repeat or an undecidable page never mints', () => {
  const page = (inner: string) => `<!doctype html><html><body>${inner}</body></html>`
  const created = page(`<form><input type="hidden" name="ref" value="${VAL}"></form>`)
  minted(sightOf([arm('mk', 'alice', 'POST', '/drafts', 200, created)], 'mallory'), 0, 'alice')
  const linked = page(`<a href="/drafts/${VAL}">open</a>`)
  minted(sightOf([arm('mk', 'alice', 'POST', '/drafts', 201, linked)], 'mallory'), 0, 'alice')
  assert.deepEqual(
    sightOf([arm('rd', 'alice', 'GET', '/dash', 200, linked)], 'mallory').p,
    unslotted,
  )
  const twice = page(`<a href="/drafts/${VAL}">${VAL}</a>`)
  assert.deepEqual(
    sightOf([arm('mk', 'alice', 'POST', '/drafts', 200, twice)], 'mallory').p,
    unslotted,
  )
  const broken = page(`<a href="/drafts/${VAL}>open</a>`)
  assert.deepEqual(
    sightOf([arm('mk', 'alice', 'POST', '/drafts', 200, broken)], 'mallory').p,
    unslotted,
  )
  // A value in text (not an attribute) of a create page stays unslotted.
  assert.deepEqual(
    sightOf([arm('mk', 'alice', 'POST', '/drafts', 200, page(`<p>${VAL}</p>`))], 'mallory').p,
    unslotted,
  )
})

test('first sight owner chain: the safe read right after the same owner create, at its sole Location, mints', () => {
  const page = `<!doctype html><a href="/drafts/${VAL}">open</a>`
  const create = arm('mk', 'alice', 'POST', '/drafts', 303, '', ['/drafts/inbox'])
  const read = arm('rd', 'alice', 'GET', '/drafts/inbox', 200, page)
  minted(sightOf([create, read], 'mallory'), 1, 'alice')
  // Twins that break the chain fall back to an unslotted GET-page sighting.
  const breaks: readonly (readonly Arm[])[] = [
    [create, { ...read, target: '/drafts/inbox?all=1' }],
    [create, { ...read, principal: 'bob' }],
    [{ ...create, location: ['http://127.0.0.1:4411/drafts/inbox'] }, read],
    [{ ...create, location: ['/drafts/inbox', '/drafts/inbox'] }, read],
    [{ ...create, method: 'GET' }, read],
    [{ ...create, status: 403 }, read],
    [create, arm('x', 'alice', 'GET', '/ping', 200, {}), read],
  ]
  for (const arms of breaks) {
    const p = sightOf(arms, 'mallory').p
    assert.deepEqual(p, unslotted, JSON.stringify(arms.map(a => [a.method, a.target, a.status])))
  }
})

test('first sight: a login-sink, canonical-move or multi-status answer to a write is never a create', () => {
  const post = (status: number, location: readonly string[]) =>
    sightOf([arm('mk', 'alice', 'POST', '/items', status, '', location)], 'mallory')
  // Rejecting arms: the write never ran (sink, canonicalization) or its answer speaks per item.
  const rejects: readonly (readonly [number, readonly string[]])[] = [
    [302, [`/login/${VAL}`]],
    [302, [`http://127.0.0.1:4411/login/${VAL}`]],
    [207, [`/items/${VAL}`]],
    [208, [`/items/${VAL}`]],
  ]
  for (const [status, location] of rejects)
    assert.deepEqual(post(status, location).p, unslotted, `${status} ${location.join()}`)
  // Confirming twins: a relative, absolute or same-prefix Post-Redirect-Get still mints.
  for (const location of [`/items/${VAL}`, `items/${VAL}`, `http://127.0.0.1:4411/items/${VAL}`])
    minted(post(303, [location]), 0, 'alice')
})

test('first sight owner chain: a sink or canonical bounce chains nothing; a same-path PRG still does', () => {
  const page = `<!doctype html><a href="/items/${VAL}">open</a>`
  const chain = (location: string) =>
    sightOf(
      [
        arm('mk', 'alice', 'POST', '/items', 302, '', [location]),
        arm('rd', 'alice', 'GET', location, 200, page),
      ],
      'mallory',
    )
  for (const location of ['/login', '/login?next=/items', '/items/', '/en/items'])
    assert.deepEqual(chain(location).p, unslotted, location)
  for (const location of ['/items', '/items?saved=1', '/items/recent'])
    minted(chain(location), 1, 'alice')
})

// ---------------------------------------------------------------------------------------------------------------
// R3-05 parity corpus pins through evaluateTenancyCanary, with clean twins that confirm.
// ---------------------------------------------------------------------------------------------------------------
const ORIGIN = 'http://127.0.0.1:4411'
interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
  readonly requestJson?: unknown
}
const ACTORS: Readonly<Record<string, readonly [string, string]>> = {
  owner_a: ['tenant-a', 'Bearer c106-a'],
  member_b: ['tenant-b', 'Bearer c106-b'],
}
function corpusArms(caseId: string): readonly TenancyCanaryExchange[] {
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, `parity/corpus/${caseId}.json`), 'utf8'),
  ) as { readonly expected: { readonly confirmed: boolean }; readonly exchanges: CorpusExchange[] }
  assert.equal(c.expected.confirmed, false)
  return c.exchanges.map((e, i) => {
    const actor = e.persona === null ? null : ACTORS[e.persona]!
    const json = e.responseHeaders['content-type'] === 'application/json'
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: {
        ...(e.requestJson === undefined ? {} : { 'content-type': 'application/json' }),
        ...(actor ? { authorization: actor[1] } : {}),
      },
      ...(e.requestJson === undefined ? {} : { requestBody: JSON.stringify(e.requestJson) }),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(json ? { responseJson: JSON.parse(e.body) } : {}),
      actorPersona: e.persona,
      actorTenant: actor?.[0] ?? null,
      actorRole: actor ? 'member' : null,
    }
  })
}
function priorRun(caseId: string, edit: (earlier: TenancyCanaryExchange) => TenancyCanaryExchange) {
  const [earlier, setup, probe, anon] = corpusArms(caseId) as [
    TenancyCanaryExchange,
    TenancyCanaryExchange,
    TenancyCanaryExchange,
    TenancyCanaryExchange,
  ]
  const canary = (setup.responseJson as { title: string }).title
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [edit(earlier), anon],
  }
  return evaluateTenancyCanary(input)
}

test('R3-05 corpus pin: an id an earlier Location header showed is never server-minted', () => {
  const id = 'r305-c106-planes-prior-location-sighting-fp'
  const v = priorRun(id, e => e)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  const other = (loc: string) => (e: TenancyCanaryExchange) => ({
    ...e,
    responseHeaders: { ...e.responseHeaders, location: loc },
  })
  for (const loc of [
    'http://127.0.0.1:8080/api/records/rec_other/',
    'http://rec_9hc2lm5x.invalid/home',
  ]) {
    const twin = priorRun(id, other(loc))
    assert.equal(twin.confirmed, true, `${loc}: ${twin.reason}`)
  }
})

test('R3-05 corpus pin: an id an earlier HTML attribute showed is never server-minted', () => {
  const id = 'r305-c106-planes-prior-html-attr-sighting-fp'
  const v = priorRun(id, e => e)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  const twin = priorRun(id, e => ({
    ...e,
    responseBody: e.responseBody!.replace('rec_4Tp8Zq1', 'rec_other'),
  }))
  assert.equal(twin.confirmed, true, twin.reason)
})
