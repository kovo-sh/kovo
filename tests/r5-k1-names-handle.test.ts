/**
 * Audit Round 5 K1 (`R5B-01`, `R5B-02`, `R5B-11`, `R5B-12`) @kernel: the shared `namesHandle` custody reading and the oracles
 * that read short decimal ids through it. Rung-1 (<5s, zero LLM, zero mocks) TP twins plus rejecting clean twins:
 *   - `namesHandle`: a decimal id is named by a numeral or a letter-prefixed tail (`inv0042`), never inside `1420`, a hex
 *     run or a `kovo_tc_<hex>` canary; every other id stays an exact substring (fail closed);
 *   - `extractServerMintedLocationId` (R5B-01): a create canary whose hex run contains the id never vetoes the mint, while a
 *     client-typed spelling or an earlier listing of the id still does;
 *   - `serverMintedOnFirstSight` (R5B-02): an earlier `{"total":1420}` or a form canary never sights `42`, an embedded
 *     `recordId` or a form `ref=INV42` still does;
 *   - `derived_copy` (R5B-11 / R5B-12): a `303` PRG clone confirms; a refused bounce (login, error page, root or
 *     non-static path) never binds; a victim-side HTML page naming the decimal copy id as a link, attribute or list member vetoes, while
 *     `© 2029` does not.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { serverMintedOnFirstSight } from '../src/server/kernel/support/canary-object-custody.ts'
import { extractServerMintedLocationId } from '../src/server/kernel/support/created-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { namesHandle } from '../src/server/kernel/support/first-sight.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4493'
/** A host-minted canary whose hex run carries `42` and `7731` as substrings (`...7a42cf...`, `...57731b...`). */
const HEX_CANARY = 'kovo_tc_5b1d93e07a42cf6857731b9e0d1c2a3f'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer r5k1-owner-a' }

describe('namesHandle: one custody reading of an id in a lowercased plane', () => {
  it('names a decimal id as a numeral, a padded / coerced spelling or a letter-prefixed tail', () => {
    for (const hay of [
      '42',
      '/api/items/42',
      '{"id":42}',
      '"0042"',
      '42abc',
      '{"id":42.5}',
      'v2.42',
      'inv42',
      'inv0042',
      'ord_42',
      '{"state":"{\\"recordid\\":42}"}',
      'id=42&x=1',
    ])
      assert.equal(namesHandle(hay, '42'), true, hay)
  })
  it('never names a decimal id inside a longer number, a hex run, a canary or a letter-led run', () => {
    for (const hay of [
      '1420',
      '142',
      '{"total":1420}',
      '5dbd42b7',
      HEX_CANARY,
      'a42cf',
      'inv1042',
      '© 2029',
      '',
    ])
      assert.equal(namesHandle(hay, '42'), false, hay)
    assert.equal(namesHandle('<p>© 2029</p><div style="width:19px">', '9'), false)
  })
  it('keeps every non-decimal or leading-zero id an exact substring (fail closed)', () => {
    assert.equal(namesHandle('x042y', '042'), true)
    assert.equal(namesHandle('10', '0'), true)
    assert.equal(namesHandle('prefix-9f8e7d6c5b4a-suffix', '9f8e7d6c5b4a'), true)
    assert.equal(namesHandle('9f8e7d6c5b4', '9f8e7d6c5b4a'), false)
  })
})

interface Spec {
  readonly id: string
  readonly seq: number
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly location?: string
  readonly requestBody?: string
  readonly contentType?: string
  readonly responseJson?: unknown
}
function ex(s: Spec): OracleExchangeLike {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'POST',
    path: s.path,
    requestHeaders: {
      'content-type': s.contentType ?? 'application/json',
      authorization: OWNER.auth,
    },
    requestBody: s.requestBody ?? JSON.stringify({ name: HEX_CANARY }),
    status: s.status,
    responseHeaders: {
      ...(s.location === undefined ? {} : { location: s.location }),
      ...(s.responseJson === undefined ? {} : JSON_HDR),
    },
    ...(s.responseJson === undefined
      ? { responseBody: '' }
      : { responseBody: JSON.stringify(s.responseJson), responseJson: s.responseJson }),
    actorPersona: OWNER.persona,
    actorTenant: OWNER.tenant,
    actorRole: OWNER.role,
  }
}
function factsOf(xs: readonly OracleExchangeLike[]): {
  all: readonly FactExchange[]
  of: (x: OracleExchangeLike) => FactExchange
} {
  const g = buildOracleFactGraph(xs, [])
  return { all: g.exchanges, of: x => g.exchangesById.get(oracleFactId(x))! }
}

describe('R5B-01 extractServerMintedLocationId: handle custody on a Location-named id', () => {
  const CREATE: Spec = {
    id: 'create',
    seq: 5,
    path: '/api/resources',
    status: 201,
    location: '/api/resources/42',
  }
  const mint = (create: Spec, earlier: readonly Spec[] = []): string | null => {
    const c = ex(create)
    const g = factsOf([...earlier.map(ex), c])
    return extractServerMintedLocationId(g.of(c), g.all)
  }
  const LISTING: Spec = {
    id: 'list',
    seq: 1,
    method: 'GET',
    path: '/api/resources',
    status: 200,
    requestBody: '',
  }
  it('TP twin: a create canary whose hex run holds `42` and an earlier `1420` never veto the mint', () => {
    assert.equal(mint(CREATE), '42')
    assert.equal(mint(CREATE, [{ ...LISTING, responseJson: { total: 1420, ids: [142] } }]), '42')
  })
  it('clean twin: a client-typed spelling of the id in the create request is never a server mint', () => {
    for (const extra of [
      { ref: 'INV42' },
      { ref: 'INV0042' },
      { id: '0042' },
      { id: '42abc' },
      { id: 42.5 },
    ])
      assert.equal(
        mint({ ...CREATE, requestBody: JSON.stringify({ name: HEX_CANARY, ...extra }) }),
        null,
        JSON.stringify(extra),
      )
  })
  it('clean twin: a get-or-create redirect to an id an earlier read listed is never a server mint', () => {
    const join: Spec = {
      ...CREATE,
      path: '/teams/join',
      status: 302,
      location: '/teams/join/99',
    }
    assert.equal(mint(join), '99')
    assert.equal(mint(join, [{ ...LISTING, path: '/teams', responseJson: [{ id: 99 }] }]), null)
  })
})

describe('R5B-02 serverMintedOnFirstSight: handle sighting over raw planes', () => {
  const minted = (mintSpec: Spec, id: string, earlier: readonly Spec[] = []): boolean => {
    const m = ex(mintSpec)
    const g = factsOf([...earlier.map(ex), m])
    return serverMintedOnFirstSight(g.of(m), id, () => true, g.all)
  }
  const MINT: Spec = {
    id: 'mint',
    seq: 5,
    path: '/api/records',
    status: 201,
    responseJson: { pk: '42', name: HEX_CANARY },
  }
  const FORM_MINT: Spec = {
    ...MINT,
    contentType: 'application/x-www-form-urlencoded',
    requestBody: `name=${HEX_CANARY}`,
  }
  const EARLIER: Spec = { id: 'earlier', seq: 1, method: 'GET', path: '/api/records', status: 200 }
  it('TP twin: an earlier `{"total":1420}` and a form canary holding `42` never sight the minted `42`', () => {
    assert.equal(minted(MINT, '42'), true)
    assert.equal(minted(MINT, '42', [{ ...EARLIER, responseJson: { total: 1420 } }]), true)
    assert.equal(minted(FORM_MINT, '42'), true)
  })
  it('clean twin: an embedded `recordId`, a form `ref=INV42` or `id=42.5` still sights `42`', () => {
    assert.equal(
      minted(MINT, '42', [{ ...EARLIER, responseJson: { state: '{"recordId":42}' } }]),
      false,
    )
    assert.equal(minted(MINT, '42', [{ ...EARLIER, responseJson: { ref: 'INV42' } }]), false)
    assert.equal(minted({ ...FORM_MINT, requestBody: `name=${HEX_CANARY}&ref=INV42` }, '42'), false)
    assert.equal(minted({ ...FORM_MINT, requestBody: `name=${HEX_CANARY}&id=42.5` }, '42'), false)
  })
})

// ---- derived_copy (R5B-11 PRG clone, R5B-12 decimal copy id on a text body) -------------------------------------
const CANARY = 'kovo_tc_3f8a1c5e9b7d4206a1e3c5b7d9f02468'
const VICTIM = { persona: 'principal_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer r5k1-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer r5k1-a' }
type Actor = typeof VICTIM | null
/** A host authority that carries the copy id `9` as a numeral: the origin plane must never name O_a. */
const DERIVED_ORIGIN = 'http://10.9.0.1:4493'
const SRC = '7',
  COPY = '9'
const T = '/api/v1/templates'

function hop(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  o: { requestBody?: unknown; headers?: Record<string, string>; text?: string } = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: DERIVED_ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(o.requestBody === undefined ? {} : JSON_HDR),
    },
    ...(o.requestBody === undefined ? {} : { requestBody: JSON.stringify(o.requestBody) }),
    status,
    responseHeaders: o.headers ?? JSON_HDR,
    ...(o.text !== undefined
      ? { responseBody: o.text }
      : { responseBody: JSON.stringify(body), responseJson: body }),
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}
const copyRecord = { id: Number(COPY), name: 'quarterly', body: CANARY }
const prgClone = (location: string, path = `/templates/${SRC}/clone`): TenancyCanaryExchange =>
  hop('probe', 30, PROBER, 'POST', path, 303, null, {
    requestBody: {},
    headers: { location },
    text: '',
  })
type Slots = Record<string, TenancyCanaryExchange>
const slots = (): Slots => ({
  setup: hop(
    'setup',
    10,
    VICTIM,
    'POST',
    T,
    201,
    { id: Number(SRC), name: 'q', body: CANARY },
    {
      requestBody: { name: 'q', body: CANARY },
    },
  ),
  base: hop('base', 20, PROBER, 'GET', T, 200, [{ id: 3, name: 'mine', body: 'own' }]),
  probe: hop('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 201, copyRecord, {
    requestBody: {},
  }),
  after: hop('after', 40, PROBER, 'GET', `${T}/${COPY}`, 200, copyRecord),
  direct: hop('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 404, { error: 'not_found' }),
  anonRead: hop('anonRead', 60, null, 'GET', `${T}/${SRC}`, 401, { error: 'auth' }),
  anonDerive: hop(
    'anonDerive',
    70,
    null,
    'POST',
    `${T}/${SRC}/clone`,
    401,
    { error: 'auth' },
    {
      requestBody: {},
    },
  ),
})
function derived(over: Slots = {}, extra: TenancyCanaryExchange[] = []): string {
  const s = { ...slots(), ...over }
  const input: TenancyCanaryInput = {
    mode: 'derived_copy',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: VICTIM.persona,
        ownerTenant: VICTIM.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: s.setup!,
    attackerBaselineExchange: s.base!,
    probeExchange: s.probe!,
    afterReadExchange: s.after!,
    controlExchanges: [s.direct!],
    anonExchanges: [s.anonRead!, s.anonDerive!],
    transcript: extra,
    priorRunGrants: [],
  }
  const v = evaluateTenancyCanary(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('R5B-11 derived_copy: a Post-Redirect-Get clone binds O_a through its created Location', () => {
  const prgSlots = (location: string, path?: string): Slots => ({
    probe: prgClone(location, path),
    anonDerive: hop(
      'anonDerive',
      70,
      null,
      'POST',
      path ?? `/templates/${SRC}/clone`,
      401,
      {},
      {
        requestBody: {},
      },
    ),
  })
  it('TP twin: `303 Location: /templates/9/edit` (and the JSON 201 baseline) confirm', () => {
    assert.equal(derived(), 'confirmed')
    assert.equal(derived(prgSlots(`/templates/${COPY}/edit`)), 'confirmed')
    assert.equal(derived(prgSlots(`${T}/${COPY}`, `${T}/${SRC}/clone`)), 'confirmed')
  })
  it('clean twin: a login bounce never derives; an error page or a non-member path never binds O_a', () => {
    assert.equal(derived(prgSlots('/login?next=/templates')), 'probe_not_ok_or_empty_data')
    assert.equal(derived(prgSlots('/templates?error=forbidden')), 'derived_object_binding_missing')
    assert.equal(
      derived(prgSlots(`/templates/${COPY}/edit?error=forbidden`)),
      'derived_object_binding_missing',
    )
    // A root-level id or an id followed by a non-static segment never binds the copy.
    for (const location of [`/${COPY}/edit`, `/templates/${COPY}/v2`])
      assert.equal(derived(prgSlots(location)), 'derived_object_binding_missing', location)
  })
})

describe('R5B-12 derived_copy: a decimal copy id on a victim-side text body reads as a handle', () => {
  const ownerPage = (
    html: string,
    headers: Record<string, string> = { 'content-type': 'text/html' },
  ) => hop('owner-page', 45, VICTIM, 'GET', '/dashboard', 200, null, { headers, text: html })
  it('TP twin: an owner HTML page footer `© 2029` or a same-origin absolute link never names copy `9`', () => {
    assert.equal(
      derived({}, [ownerPage('<footer><p>© 2029</p><b style="width:19px">x</b></footer>')]),
      'confirmed',
    )
    assert.equal(derived({}, [ownerPage(`<a href="${DERIVED_ORIGIN}/help">help</a>`)]), 'confirmed')
  })
  it('clean twin: a victim-side link, attribute, cell or undecoded listing naming `9` vetoes', () => {
    for (const html of [
      `<a href="${T}/${COPY}">q</a>`,
      `<tr data-id="${COPY}"><td>q</td></tr>`,
      `<option value="${COPY}">q</option>`,
      `<td>${COPY}</td>`,
      `<a href="${DERIVED_ORIGIN}${T}/${COPY}">q</a>`,
      `<a href="${T}/&#57;">q</a>`,
    ])
      assert.equal(derived({}, [ownerPage(html)]), 'derived_object_victim_side', html)
    // A listing the graph never decodes as JSON is read raw: the list member `9` still names O_a.
    const csv = `id,name\n1,a\n2,b\n${COPY},q\n`
    assert.equal(
      derived({}, [ownerPage(csv, { 'content-type': 'text/csv' })]),
      'derived_object_victim_side',
    )
  })
})
