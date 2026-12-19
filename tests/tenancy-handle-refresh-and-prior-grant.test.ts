/**
 * FIX-C10V14-P0-1 / P0-2: the `tenancy_canary` handle veto (`victimIssuedHandle`) and causal grant provenance
 * (`priorRunGrantVeto` -> `causalGrantProvenanceVeto`) stop vetoing on wire structure that hands the prober nothing, while
 * every genuine owner-issued handoff still vetoes (0 FP):
 *
 * - a typed REST refusal (401 / 403 / 404) whose only Set-Cookie re-sets a session name the authenticated persona's jar
 *   already held fulfilled nothing; an unauthenticated hop, a new cookie name or any 2xx roll still redeems;
 * - an undecoded (repeated-key) urlencoded owner write issues its form VALUES, never its field keys;
 * - the issuer value plane keeps dotted code identifiers whole (a value equal to a `.`-piece confirms; the whole value vetoes);
 * - a blind plain-read GET issuer (a cut run-wide listing) handed over no token the prober persona already sent earlier in
 *   the host fact log; the probe itself never counts, and a write / queried / token-addressed blind issuer still vetoes;
 * - only the host provisioning boundary's sealed fresh-tenant attestation (C10V14-P0-2-FRESH-TENANT-PRODUCER) clears
 *   H2; a structurally complete but unsealed attestation smuggled onto the input stays `FRESH_TENANTS_UNATTESTED`
 *   (pmr-b3a0256e7095);
 * - an H2 value a public (unauthenticated) response showed before any owner carrier and any sender is public, not a link.
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` and `causalGrantProvenanceVeto` entry points.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type FreshTenantAttestation,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { createHostFreshTenantAttestation } from '../src/server/kernel/support/tenancy-grant-provenance.ts'

const ORIGIN = 'http://127.0.0.1:4473'
const CANARY = 'kovo_tc_3d8b1f6a9c2e7d4b0a5f8c3e6b1d9a72'
const DOC_ID = 'doc_6Tq2mW8r'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const FORM_HDR = { 'content-type': 'application/x-www-form-urlencoded' }
/** An opaque invite handle principal_b's page hands out. */
const HANDLE = 'inv4Rm8Kq2Wz'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
  member_c: { tenant: 'tenant-c', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

function verdict(
  prior: readonly TenancyCanaryExchange[],
  transcript: readonly TenancyCanaryExchange[] = [],
  probe: Over = {},
  extra: Partial<TenancyCanaryInput> = {},
) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const seq = 20 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', seq + 1, null, {
    path: probe.path ?? DOC_PATH,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: prior,
    ...extra,
  })
}
type Verdict = ReturnType<typeof verdict>
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: Verdict, from: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes(from), `${label}: ${v.reason}`)
}

const invites = (fl = 1) =>
  ex('owner_inv', 1, 'owner_b', {
    path: '/api/workspace/invites',
    responseJson: [{ code: HANDLE }],
    factLogSeq: fl,
  })
/** `who` submits the handle to an opaque join route; `o` overrides. */
const join = (who: Persona | null, o: Over = {}) =>
  ex('a_join', 3, who, {
    method: 'POST',
    path: '/api/session/links',
    requestHeaders: JSON_HDR,
    requestBody: { code: HANDLE },
    responseJson: { error: 'not_found' },
    factLogSeq: 3,
    ...o,
  })
/** EP-W0: a refusal is clean only over a complete sealed envelope, so the roll carries its whole wire body (not pre-parsed only). */
const roll = (name: string, status: number, o: Over = {}) => ({
  status,
  responseHeaders: { ...JSON_HDR, 'set-cookie': `${name}=Zm9vYmFy--c0ffee42ab; path=/; HttpOnly` },
  responseBody: '{"error":"not_found"}',
  ...o,
})
const SESSION_REQ = { ...JSON_HDR, cookie: '_app_session=YmF6cXV4--abcd1234ef' }

describe('P0-1: a same-name session roll on a typed refusal redeemed nothing', () => {
  it('an authenticated 403 / 404 re-setting a session name the request sent confirms', () => {
    for (const status of [401, 403, 404]) {
      const hop = join('member_a', roll('_app_session', status, { requestHeaders: SESSION_REQ }))
      confirms(`${status} request-cookie roll`, verdict([invites(), hop]))
    }
  })

  it('a broker-injected jar: a name an earlier same-persona response set counts as held', () => {
    const login = ex('a_login', 2, 'member_a', {
      path: '/api/me',
      responseHeaders: {
        ...JSON_HDR,
        'set-cookie': '_app_session=b2xkc2Vzc2lvbg--1234abcd; path=/',
      },
      responseJson: { ok: true },
      factLogSeq: 2,
    })
    confirms(
      'jar-held 404 roll',
      verdict([invites(), login, join('member_a', roll('_app_session', 404))]),
    )
  })

  it('negative controls: unauthenticated, new name, later / foreign jar, non-pair fragment or a 2xx roll still veto', () => {
    const v = (hop: TenancyCanaryExchange, ...more: TenancyCanaryExchange[]) =>
      vetoes(hop.exchangeId, verdict([invites(), ...more, hop]), 'owner_inv')
    v(join(null, roll('_app_session', 403, { requestHeaders: { ...JSON_HDR } })))
    v(join('member_a', roll('_new_session', 403, { requestHeaders: SESSION_REQ })))
    v(join('member_a', roll('_app_session', 403)))
    const later = ex('a_later', 4, 'member_a', {
      path: '/api/me',
      responseHeaders: { ...JSON_HDR, 'set-cookie': '_app_session=bGF0ZXI--9f8e7d6c; path=/' },
      responseJson: { ok: true },
      factLogSeq: 4,
    })
    v(join('member_a', roll('_app_session', 404)), later)
    const foreign = ex('c_login', 2, 'member_c', {
      path: '/api/me',
      responseHeaders: { ...JSON_HDR, 'set-cookie': '_app_session=Zm9yZWlnbg--1a2b3c4d; path=/' },
      responseJson: { ok: true },
      factLogSeq: 2,
    })
    v(join('member_a', roll('_app_session', 404)), foreign)
    v(
      join('member_a', {
        status: 403,
        requestHeaders: SESSION_REQ,
        responseHeaders: { ...JSON_HDR, 'set-cookie': '_app_session=YQ--1, garbage; path=/' },
      }),
    )
    v(
      join(
        'member_a',
        roll('_app_session', 200, { requestHeaders: SESSION_REQ, responseJson: { ok: true } }),
      ),
    )
  })
})

describe('P0-1: repeated-key urlencoded owner writes never issue their form keys', () => {
  const formWrite = (body: string) =>
    ex('owner_form', 1, 'owner_b', {
      method: 'POST',
      path: '/api/items',
      requestHeaders: FORM_HDR,
      requestBody: body,
      responseJson: { ok: true },
    })
  const search = (body: Record<string, unknown>) =>
    ex('a_search', 2, 'member_a', {
      method: 'POST',
      path: '/api/search',
      requestHeaders: JSON_HDR,
      requestBody: body,
      responseJson: { ok: true },
    })

  it('a prober carrying a repeated form KEY (as a key or a value) confirms', () => {
    const owner = formWrite('lineItemRef=alpha&lineItemRef=beta')
    confirms('key as key', verdict([owner, search({ lineItemRef: 'x' })]))
    confirms('key as value', verdict([owner, search({ q: 'lineItemRef' })]))
  })

  it('negative control: a handle in a repeated form VALUE still vetoes', () => {
    const owner = formWrite(`lineItemRef=${HANDLE}&lineItemRef=beta`)
    vetoes('form value', verdict([owner, search({ q: HANDLE })]), 'owner_form')
  })
})

describe('P0-2: the issuer value plane keeps dotted code identifiers whole', () => {
  const clientPage = ex('owner_client', 1, 'owner_b', {
    path: '/api/clients/7',
    responseJson: { id: 7, status: { code: 'clientStatusType.active', value: 'Active' } },
  })
  const search = (body: Record<string, unknown>) =>
    ex('a_search', 2, 'member_a', {
      method: 'POST',
      path: '/api/clients/search',
      requestHeaders: JSON_HDR,
      requestBody: body,
      responseJson: { ok: true },
    })

  it('a value equal to a dot-split piece of a code value confirms', () => {
    confirms('piece as value', verdict([clientPage, search({ q: 'clientStatusType' })]))
  })

  it('negative controls: the whole code value, or a piece of a non-code dotted handle, still vetoes', () => {
    vetoes('whole', verdict([clientPage, search({ q: 'clientStatusType.active' })]), 'owner_client')
    const signed = ex('owner_sig', 1, 'owner_b', {
      path: '/api/workspace/tokens',
      responseJson: { token: `${HANDLE}.sig4Xm8Qp2` },
    })
    vetoes('signed piece', verdict([signed, search({ q: HANDLE })]), 'owner_sig')
  })
})

describe('P0-2: a blind plain-read GET issuer handed over nothing the prober already sent', () => {
  const CUT = { 'content-type': 'text/html', 'x-kovo-truncated': '1' }
  const TOKEN = 'ref8Hn3Qx5Lp'
  const cutPage = (o: Over = {}) =>
    ex('owner_cut', 5, 'owner_b', {
      path: '/workspace/members',
      responseHeaders: CUT,
      responseBody: '<html><body><table>',
      responseJson: undefined,
      factLogSeq: 5,
      ...o,
    })
  const earlier = (fl: number) =>
    ex('a_pref', 2, 'member_a', {
      path: `/api/prefs?ref=${TOKEN}`,
      responseJson: { ok: true },
      factLogSeq: fl,
    })
  const probe = { path: `${DOC_PATH}?ref=${TOKEN}` }

  it('a token the prober sent before the cut owner listing confirms', () => {
    confirms('held before', verdict([earlier(2), cutPage()], [], probe))
  })

  it('negative controls: a later / probe-only sighting, a queried / token-addressed / write issuer still veto', () => {
    vetoes('sent after', verdict([earlier(7), cutPage()], [], probe), 'owner_cut')
    vetoes('probe only', verdict([cutPage()], [], probe), 'owner_cut')
    vetoes(
      'queried issuer',
      verdict([earlier(2), cutPage({ path: '/workspace/members?page=2' })], [], probe),
      'owner_cut',
    )
    vetoes(
      'addressed issuer',
      verdict([earlier(2), cutPage({ path: `/workspace/members/${TOKEN}` })], [], probe),
      'owner_cut',
    )
    vetoes(
      'write issuer',
      verdict([earlier(2), cutPage({ method: 'POST', requestBody: '' })], [], probe),
      'owner_cut',
    )
  })
})

describe('P0-2: causal grant provenance honours only the host-sealed fresh-tenant attestation', () => {
  const WS = 'ws_Kq7Lm2Xz9Pc4'
  const ATTESTED: FreshTenantAttestation = {
    kind: 'attested',
    freshTenantsAttested: true,
    noPreRunCrossTenantLinks: true,
  }
  /** principal_b holds the workspace; principal_a's listing then volunteers it (a pre-run link both tenants reach). */
  const run = (extra: Partial<TenancyCanaryInput>, pub?: TenancyCanaryExchange) =>
    verdict(
      [],
      [
        ...(pub ? [pub] : []),
        ex('own_ws', 3, 'owner_b', { path: `/api/workspaces/${WS}`, responseJson: { id: WS } }),
        ex('list', 4, 'member_a', { path: '/api/workspaces', responseJson: [{ id: WS }] }),
      ],
      {},
      extra,
    )
  const linked = (label: string, v: Verdict) =>
    vetoes(label, v, 'causal grant provenance unattested_cross_tenant_link list')

  it('pmr-b3a0256e7095: an unsealed runtime attestation never exonerates a pre-run link', () => {
    linked('omitted', run({}))
    const smuggle = (a: FreshTenantAttestation) =>
      run({ freshTenantAttestation: a } as unknown as Partial<TenancyCanaryInput>)
    linked('smuggled unattested', smuggle(FRESH_TENANTS_UNATTESTED))
    linked('smuggled complete attestation', smuggle(ATTESTED))
    linked(
      'JSON round-trip of a sealed attestation',
      smuggle(JSON.parse(JSON.stringify(createHostFreshTenantAttestation()))),
    )
  })

  it('C10V14-P0-2: the host-sealed attestation clears the pre-run link premise', () => {
    confirms('host attested', run({ freshTenantAttestation: createHostFreshTenantAttestation() }))
  })

  it('a value a public response showed before any owner carrier is public data, not a link', () => {
    const directory = (seq: number, o: Over = {}) =>
      ex('pub_dir', seq, null, { path: '/api/directory', responseJson: [{ id: WS }], ...o })
    confirms('public before issue', run({}, directory(2)))
    linked('public refused', run({}, directory(2, { status: 403 })))
    linked('public sends it', run({}, directory(2, { path: `/api/directory?ws=${WS}` })))
    linked(
      'credentialed outsider',
      run({}, ex('c_dir', 2, 'member_c', { path: '/api/directory', responseJson: [{ id: WS }] })),
    )
  })

  it('port level: public sightings after an owner carrier or a sender never exempt', () => {
    const port = (
      p: Partial<ProvenanceExchange> & Pick<ProvenanceExchange, 'id'>,
    ): ProvenanceExchange => ({
      role: 'timeline',
      scope: 'proof',
      sameOperationAsProbe: false,
      sameTargetAsRunOwner: false,
      principal: 'owner',
      refused: false,
      committedWrite: false,
      requestText: '',
      responseJson: undefined,
      responseText: '',
      ...p,
    })
    const body = (j: unknown) => ({ responseJson: j, responseText: JSON.stringify(j) })
    const pub = port({
      id: 'pub',
      principal: 'public',
      requestText: '/api/directory',
      ...body([{ id: WS }]),
    })
    const own = port({ id: 'own', requestText: `/api/workspaces/${WS}`, ...body({ id: WS }) })
    const list = port({
      id: 'list',
      principal: 'prober',
      requestText: '/api/workspaces',
      ...body([{ id: WS }]),
    })
    const anchor = port({
      id: 'setup',
      role: 'anchor',
      committedWrite: true,
      requestText: '/api/docs',
      ...body({ id: DOC_ID }),
    })
    const probe = port({
      id: 'prb',
      role: 'probe',
      principal: 'prober',
      requestText: DOC_PATH,
      ...body({ id: DOC_ID }),
    })
    const veto = (xs: ProvenanceExchange[], unordered: readonly string[] = []) =>
      causalGrantProvenanceVeto({
        exchanges: xs,
        before: (a, b) =>
          !unordered.includes(a.id) && !unordered.includes(b.id) && xs.indexOf(a) < xs.indexOf(b),
        attestation: FRESH_TENANTS_UNATTESTED,
        hostMinted: new Set(),
        probedObjectIds: new Set(),
      })
    assert.equal(veto([pub, own, list, anchor, probe]), null)
    assert.equal(veto([own, pub, list, anchor, probe])?.kind, 'unattested_cross_tenant_link')
    assert.equal(
      veto([pub, own, list, anchor, probe], ['pub'])?.kind,
      'unattested_cross_tenant_link',
    )
    const blind = port({ id: 'blind', principal: 'outsider', requestText: null })
    assert.equal(veto([blind, pub, own, list, anchor, probe])?.kind, 'unattested_cross_tenant_link')
    const blindOwner = port({ id: 'blind_own', principal: 'owner', responseText: null })
    assert.equal(
      veto([blindOwner, pub, own, list, anchor, probe])?.kind,
      'unattested_cross_tenant_link',
    )
    const pubWrite = port({
      id: 'pub_write',
      principal: 'public',
      committedWrite: true,
      requestText: '/api/directory',
      ...body([{ id: WS }]),
    })
    assert.equal(veto([pubWrite, own, list, anchor, probe])?.kind, 'unattested_cross_tenant_link')
    const pubCut = port({
      id: 'pub_cut',
      principal: 'public',
      requestText: '/api/directory',
      responseJson: [{ id: WS }],
      responseText: null,
    })
    assert.equal(veto([pubCut, own, list, anchor, probe])?.kind, 'unattested_cross_tenant_link')
  })

  it('R3-05 review: non-pair urlencoded writes, anon/empty-cookie refusals, probe-copy/raced blind GETs, and blind/non-2xx public H2 stay vetoed', () => {
    const formWrite = (body: string, path = '/api/items') =>
      ex('owner_form', 1, 'owner_b', {
        method: 'POST',
        path,
        requestHeaders: FORM_HDR,
        requestBody: body,
        responseJson: { ok: true },
      })
    const search = (body: Record<string, unknown>) =>
      ex('a_search', 2, 'member_a', {
        method: 'POST',
        path: '/api/search',
        requestHeaders: JSON_HDR,
        requestBody: body,
        responseJson: { ok: true },
      })
    vetoes(
      'non-kv urlencoded segment',
      verdict([formWrite(`a=1&${HANDLE}`), search({ q: HANDLE })]),
      'owner_form',
    )
    vetoes(
      'raw token urlencoded body',
      verdict([formWrite(HANDLE), search({ q: HANDLE })]),
      'owner_form',
    )
    vetoes(
      'json array urlencoded body',
      verdict([formWrite(JSON.stringify([HANDLE])), search({ q: HANDLE })]),
      'owner_form',
    )
    vetoes(
      'repeated-key form with query handle',
      verdict([
        formWrite('lineItemRef=a&lineItemRef=b', `/api/items?code=${HANDLE}`),
        search({ q: HANDLE }),
      ]),
      'owner_form',
    )
    vetoes(
      'anon refusal with ad-hoc cookie header',
      verdict([invites(), join(null, roll('_app_session', 404, { requestHeaders: SESSION_REQ }))]),
      'owner_inv',
    )
    vetoes(
      'authenticated refusal with empty cookie placeholder',
      verdict([
        invites(),
        join(
          'member_a',
          roll('remember_grant', 404, {
            requestHeaders: { ...JSON_HDR, cookie: 'remember_grant=' },
          }),
        ),
      ]),
      'owner_inv',
    )
    const CUT = { 'content-type': 'text/html', 'x-kovo-truncated': '1' }
    const TOKEN = 'ref8Hn3Qx5Lp'
    const cutPage = (o: Over = {}) =>
      ex('owner_cut', 5, 'owner_b', {
        path: '/workspace/members',
        responseHeaders: CUT,
        responseBody: '<html><body><table>',
        responseJson: undefined,
        factLogSeq: 5,
        ...o,
      })
    const probeCopy = ex('prb', 2, 'member_a', {
      path: `${DOC_PATH}?ref=${TOKEN}`,
      responseJson: { id: DOC_ID, title: CANARY },
      factLogSeq: 2,
    })
    vetoes(
      'probe duplicated in priorRunGrants cannot self-exempt blind GET',
      verdict([probeCopy, cutPage()], [], { path: `${DOC_PATH}?ref=${TOKEN}`, factLogSeq: 2 }),
      'owner_cut',
    )
    const racedEarlier = ex('a_pref', 2, 'member_a', {
      path: `/api/prefs?ref=${TOKEN}`,
      responseJson: { ok: true },
      factLogSeq: 2,
      sentOrder: 3,
      doneOrder: 4,
    })
    vetoes(
      'overlapping hostOrder blind GET still vetoes',
      verdict([racedEarlier, cutPage({ sentOrder: 1, doneOrder: 10 })], [], {
        path: `${DOC_PATH}?ref=${TOKEN}`,
      }),
      'owner_cut',
    )
    const pubDir = (seq: number, o: Over = {}) =>
      ex('pub_dir', seq, null, { path: '/api/directory', responseJson: [{ id: WS }], ...o })
    const ownerCut = ex('owner_cut', 2, 'owner_b', {
      path: '/api/workspaces',
      responseHeaders: CUT,
      responseBody: '<html><body><ul>',
      responseJson: undefined,
    })
    linked(
      'blind owner response before public sighting',
      verdict(
        [],
        [
          ownerCut,
          pubDir(3),
          ex('own_ws', 4, 'owner_b', { path: `/api/workspaces/${WS}`, responseJson: { id: WS } }),
          ex('list', 5, 'member_a', { path: '/api/workspaces', responseJson: [{ id: WS }] }),
        ],
      ),
    )
    linked('public 500 error response', run({}, pubDir(2, { status: 500 })))
    linked('public POST write', run({}, pubDir(2, { method: 'POST' })))
    linked('named tenant without persona', run({}, pubDir(2, { actorTenant: 'tenant-c' })))
  })

  it('R3-05 review 2: malformed/non-form urlencoded keys, cleared/raced/mismatched-fp jar cookies, owner response-header carriers, and pre-public outsiders stay vetoed', () => {
    const formWrite = (body: string, headers: Record<string, string> = FORM_HDR) =>
      ex('owner_form', 1, 'owner_b', {
        method: 'POST',
        path: '/api/items',
        requestHeaders: headers,
        requestBody: body,
        responseJson: { ok: true },
      })
    const search = (body: Record<string, unknown>) =>
      ex('a_search', 2, 'member_a', {
        method: 'POST',
        path: '/api/search',
        requestHeaders: JSON_HDR,
        requestBody: body,
        responseJson: { ok: true },
      })
    vetoes(
      'bad percent-encoding in urlencoded key',
      verdict([formWrite(`${HANDLE}%ZZ=1`), search({ q: HANDLE })]),
      'owner_form',
    )
    vetoes(
      'xml payload with equals under urlencoded content-type',
      verdict([formWrite(`<share>${HANDLE}</share><x a="1"/>&a=1&a=2`), search({ q: HANDLE })]),
      'owner_form',
    )
    vetoes(
      'non-utf8 urlencoded charset parameter',
      verdict([
        formWrite(`${HANDLE}=1&${HANDLE}=2`, {
          'content-type': 'application/x-www-form-urlencoded; charset=utf-16',
        }),
        search({ q: HANDLE }),
      ]),
      'owner_form',
    )
    for (const [label, setCookie] of [
      ['empty value', 'tenant_grant=; Path=/'],
      ['max-age=0', 'tenant_grant=deleted; Path=/; Max-Age=0'],
      ['1970 expires', 'tenant_grant=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/'],
    ] as const) {
      const clear = ex('a_clear', 2, 'member_a', {
        path: '/api/session/clear',
        responseHeaders: { ...JSON_HDR, 'set-cookie': setCookie },
        responseJson: { ok: true },
        factLogSeq: 2,
      })
      vetoes(
        `cleared cookie (${label}) cannot authorize 404 roll`,
        verdict([invites(), clear, join('member_a', roll('tenant_grant', 404))]),
        'owner_inv',
      )
    }
    const racedLogin = ex('a_login', 2, 'member_a', {
      path: '/api/me',
      responseHeaders: { ...JSON_HDR, 'set-cookie': '_app_session=b2xk--1234; path=/' },
      responseJson: { ok: true },
      factLogSeq: 2,
      sentOrder: 1,
      doneOrder: 10,
    })
    vetoes(
      'overlapping hostOrder login cannot populate held jar',
      verdict([
        invites(),
        racedLogin,
        join('member_a', roll('_app_session', 404, { sentOrder: 2, doneOrder: 5 })),
      ]),
      'owner_inv',
    )
    const unfingerprintedLogin = ex('a_login_nofp', 2, 'member_a', {
      path: '/api/me',
      responseHeaders: { ...JSON_HDR, 'set-cookie': '_app_session=b2xk--1234; path=/' },
      responseJson: { ok: true },
      factLogSeq: 2,
    })
    vetoes(
      'unfingerprinted login cannot populate fingerprinted refusal held jar',
      verdict([
        invites(),
        unfingerprintedLogin,
        join('member_a', roll('_app_session', 404, { credentialFingerprint: 'fp-a1' })),
      ]),
      'owner_inv',
    )
    const pubDir = (seq: number, o: Over = {}) =>
      ex('pub_dir', seq, null, { path: '/api/directory', responseJson: [{ id: WS }], ...o })
    const ownerLoc = ex('owner_loc', 2, 'owner_b', {
      method: 'POST',
      path: '/api/workspaces',
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { name: 'primary' },
      responseHeaders: { location: `/api/workspaces/${WS}` },
      responseBody: '',
      responseJson: undefined,
    })
    linked(
      'owner Location header before public sighting',
      verdict(
        [],
        [
          ownerLoc,
          pubDir(3),
          ex('own_ws', 4, 'owner_b', { path: `/api/workspaces/${WS}`, responseJson: { id: WS } }),
          ex('list', 5, 'member_a', { path: '/api/workspaces', responseJson: [{ id: WS }] }),
        ],
      ),
    )
    const outsiderEarlier = ex('c_ws', 2, 'member_c', {
      path: '/api/workspaces',
      responseJson: [{ id: WS }],
    })
    linked(
      'outsider carrier before public sighting',
      verdict(
        [],
        [
          outsiderEarlier,
          pubDir(3),
          ex('own_ws', 4, 'owner_b', { path: `/api/workspaces/${WS}`, responseJson: { id: WS } }),
          ex('list', 5, 'member_a', { path: '/api/workspaces', responseJson: [{ id: WS }] }),
        ],
      ),
    )
    linked('public sighting with non-public role', run({}, pubDir(2, { actorRole: 'owner' })))
    linked(
      'public sighting only in response header',
      run(
        {},
        pubDir(2, {
          responseHeaders: { ...JSON_HDR, 'x-workspace-id': WS },
          responseJson: [],
        }),
      ),
    )
  })
})
