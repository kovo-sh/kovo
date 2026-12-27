/**
 * FIX-C10V11-HANDLE-VETO-BLIND-CARRIER: `victimIssuedHandle` reads a blind plane (a principal_b response the sealed view
 * cannot read whole: broker-cut, clipped before its declared `Content-Length`; the undecodable request of a statusless,
 * unrecorded-response hop, e.g. an unenumerable multipart / formset POST) as hiding WHICH tokens it issued, never as a verdict on its own. A blind issuer
 * pairs only with a redeemer carrying >= 1 candidate token (the same floor / skip / schema filters a seen pair uses), so a
 * truncated sibling-worker GET, a clipped HTML navigation page or a lossy form POST anywhere in the run log no longer
 * vetoes every later `tenancy_canary` round whose by-id probe carries nothing but the victim id and its persona stamp.
 * Every genuine handoff still vetoes `intervening_share_or_grant` (0 FP): the probe or a principal_a hop carrying a handle
 * (query, cookie, header, body) after a blind principal_b issuer, a blind principal_a redeemer, and every seen issuer.
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point (principal_b = `owner_b`, principal_a =
 * `member_a`; the probe's credential plane is the tenancy view's persona stamp), plus the host projection
 * (`HostFactLog` -> real `provePriorRunGrants` -> kernel) for the run-wide sibling GET.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const CANARY = 'kovo_tc_5e2b8d1f4a7c3e9b6d0a2f8c1e4b7d36'
const DOC_ID = 'doc_8Lm3qT6v'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
/** An opaque share handle principal_b's page hands out (only ever in the part of a body the view cannot read). */
const HANDLE = 'shr4Kq9Wm2xT'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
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
    // The tenancy kernel view's credential plane: a persona-stable attested stamp (prove-exchange-views.ts).
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

const HTML = '<html><head><script src="/assets/app-4f2a9c1e.js"></script></head><body><nav>'
const html = (body: string) => `${body}<a href="/settings">Settings</a></nav></body></html>`
/** principal_b's sibling-worker workspace page; `hdr` overrides make the captured body blind. */
const ownerPage = (id: string, body: string, hdr: Record<string, string>): TenancyCanaryExchange =>
  ex(id, 1, 'owner_b', {
    path: '/workspace/members',
    responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...hdr },
    responseBody: body,
  })
/** Broker-cut capture (reserved `x-kovo-truncated` mark): the handle sat past the cut. */
const cutPage = ownerPage('sib_cut', HTML, { 'x-kovo-truncated': '1' })
/** Clipped before its declared `Content-Length` (e.g. a recorder-shortened HTML navigation page). */
const clippedPage = ownerPage('sib_clip', HTML, {
  'content-length': String(Buffer.byteLength(html(`${HTML}<p>${HANDLE}</p>`))),
})
/** A complete HTML navigation page full of framework camelCase / digit tokens, none of them on the probe. */
const seenPage = ownerPage(
  'sib_seen',
  html(`${HTML}<script>new XMLHttpRequest(); document.getElementById("v2Panel")</script>`),
  {},
)
/** The host's part summary (no wire envelope) under a declared multipart boundary: the body never decodes. */
const PARTS = JSON.stringify([
  { name: 'form-0-order', value: '2' },
  { name: 'form-1-order', value: '1' },
])
/** principal_b's article-order formset POST whose response never arrived (statusless) and whose recorded body does not
 * decode as its declared multipart envelope: an unenumerable request plane, i.e. a blind issuer. */
const lossyFormset = ex('sib_form', 1, 'owner_b', {
  method: 'POST',
  path: '/workspace/articles/reorder',
  status: undefined,
  requestHeaders: { 'content-type': 'multipart/form-data; boundary=kovoFormSet' },
  requestBody: PARTS,
  responseHeaders: {},
})

function verdict(
  prior: readonly TenancyCanaryExchange[],
  transcript: readonly TenancyCanaryExchange[] = [],
  probe: Over = {},
) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const seq = 2 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', seq + 1, null, {
    path: DOC_PATH,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return judgeRecordedTenancy({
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
  })
}
const confirms = (label: string, v: ReturnType<typeof verdict>) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
/** `from`: the issuer the veto names (omitted: any principal_b hop may be the one a blind redeemer pairs with). */
const vetoes = (label: string, v: ReturnType<typeof verdict>, from = '') => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes(`victim-issued handle from ${from}`), `${label}: ${v.reason}`)
}
/** principal_a submits `code` to an opaque join route (200 ack): a redeemer hop. */
const join = (seq: number, code: string, o: Over = {}) =>
  ex('join', seq, 'member_a', {
    method: 'POST',
    path: '/api/session/links',
    requestHeaders: JSON_HDR,
    requestBody: { code },
    responseJson: { ok: true },
    ...o,
  })

describe('blind sibling / form issuers no longer poison a carrier-free probe', () => {
  it('a broker-cut sibling GET, a clipped HTML page and a lossy formset POST each confirm', () => {
    confirms('cut sibling GET', verdict([cutPage]))
    confirms('clipped HTML page', verdict([clippedPage]))
    confirms('lossy formset POST', verdict([lossyFormset]))
    confirms('all three run-wide', verdict([cutPage, clippedPage, lossyFormset]))
    confirms('cut page in the round', verdict([], [{ ...cutPage, seq: 2 }]))
  })

  it('a complete HTML page of framework camelCase / digit tokens the probe never sends confirms', () => {
    confirms('seen framework page', verdict([seenPage]))
  })
})

describe('every genuine handoff past a blind issuer still vetoes (0 FP)', () => {
  it('the probe carrying a handle (query, cookie, header) vetoes on the blind issuer', () => {
    const query = { path: `${DOC_PATH}?share=${HANDLE}`, query: { share: HANDLE } }
    vetoes('cut + query', verdict([cutPage], [], query), 'sib_cut')
    const cookie = { requestHeaders: { cookie: `share_grant=${HANDLE}` } }
    vetoes('clipped + cookie', verdict([clippedPage], [], cookie), 'sib_clip')
    const header = { requestHeaders: { 'x-share-token': HANDLE } }
    vetoes('lossy formset + header', verdict([lossyFormset], [], header), 'sib_form')
  })

  it('a principal_a redeemer hop carrying a code after the blind issuer vetoes', () => {
    vetoes('join after cut page', verdict([cutPage], [join(2, HANDLE)]), 'sib_cut')
    vetoes('join after lossy formset', verdict([lossyFormset], [join(2, HANDLE)]), 'sib_form')
  })

  it('a blind principal_a redeemer still pairs with any earlier principal_b issuer', () => {
    const issuer = ex('owner_ref', 1, 'owner_b', {
      path: '/api/workspace/summary',
      responseJson: { ref: HANDLE },
    })
    const blindHop = join(2, HANDLE, {
      status: undefined,
      requestHeaders: { 'content-type': 'multipart/form-data; boundary=kovoFormSet' },
      requestBody: PARTS,
      responseJson: undefined,
      responseHeaders: {},
    })
    vetoes('unenumerable statusless redeemer', verdict([issuer], [blindHop]))
  })

  it('a seen issuer still vetoes a probe carrying its handle', () => {
    const page = ownerPage('sib_share', html(`${HTML}<a href="/s/${HANDLE}">share</a>`), {})
    vetoes(
      'seen share link',
      verdict([page], [], { requestHeaders: { 'x-share': HANDLE } }),
      'sib_share',
    )
  })

  it('R3-05 review: key-only carriers, emptyRead/static hops, and raced blind issuers still veto', () => {
    // Key-only query carrier on the probe (`c.t` empty, `c.k` non-empty) + blind issuer recorded after probe in factLogSeq.
    vetoes(
      'raced cut page + key-only query on probe',
      verdict([{ ...cutPage, factLogSeq: 9 }], [], {
        path: `${DOC_PATH}?${HANDLE}=1`,
        query: { [HANDLE]: '1' },
        factLogSeq: 2,
      }),
      'sib_cut',
    )
    // Key-only JSON map key on a redeemer hop (`c.t` empty, `c.k` non-empty) after a blind issuer.
    const mapKeyJoin = ex('map_join', 2, 'member_a', {
      method: 'POST',
      path: '/api/session/links',
      requestHeaders: JSON_HDR,
      requestBody: JSON.stringify({ [HANDLE]: true }),
      responseJson: { ok: true },
    })
    vetoes('cut page + key-only JSON map hop', verdict([cutPage], [mapKeyJoin]), 'sib_cut')
    // Empty-collection plain GET carrying a handle never waives a blind plain-GET issuer.
    const emptyReadHop = ex('empty_hop', 2, 'member_a', {
      path: `/api/invites/${HANDLE}/items`,
      responseBody: '{"items":[]}',
      responseJson: { items: [] },
    })
    vetoes('cut plain GET + emptyRead hop', verdict([cutPage], [emptyReadHop]), 'sib_cut')
    // Public static subresource hop carrying a handle never waives a blind issuer.
    const staticHop = ex('static_hop', 2, 'member_a', {
      path: `/assets/chunk-${HANDLE}.js`,
      responseHeaders: {
        'content-type': 'text/javascript',
        'cache-control': 'public, max-age=3600',
      },
      responseBody: 'export const x = 1;',
    })
    vetoes('cut page + static hop', verdict([cutPage], [staticHop]), 'sib_cut')
    // Blind redeemer still vetoes against a blind issuer.
    const blindHop = join(2, HANDLE, {
      status: undefined,
      requestHeaders: { 'content-type': 'multipart/form-data; boundary=kovoFormSet' },
      requestBody: PARTS,
      responseJson: undefined,
      responseHeaders: {},
    })
    vetoes('blind issuer + blind redeemer', verdict([cutPage], [blindHop]))
  })
})

describe('host projection: a truncated sibling GET in the run fact log', () => {
  const dir = {
    personaInfoOf: (p: string) => ({
      tenant: PERSONAS[p as Persona]?.tenant ?? null,
      role: PERSONAS[p as Persona]?.role ?? null,
    }),
    credentialFingerprintOf: (p: string) => `fp-${p}`,
  }
  const priorOf = () => {
    const factLog = new HostFactLog({})
    factLog.recordExchange({
      exchangeId: 'sib_get',
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: '/workspace/members',
      status: 200,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'text/html; charset=utf-8', 'x-kovo-truncated': '1' },
      rawResponseBody: HTML,
      actor: 'owner_b',
      actorTenant: 'tenant-b',
    })
    const evidence = { kind: 'recorded', factLog, recordedIds: new Set<string>() } as const
    return provePriorRunGrantsWithCustody(evidence, [{ exchangeId: 'prb' }], dir).priorRunGrants
  }

  it('confirms a carrier-free probe and vetoes one carrying a handle', () => {
    const prior = priorOf()
    assert.deepEqual(
      prior.map(g => [g.exchangeId, g.actorTenant, g.factLogSeq]),
      [['sib_get', 'tenant-b', 1]],
    )
    confirms('projected cut sibling GET', verdict(prior))
    const query = { path: `${DOC_PATH}?share=${HANDLE}`, query: { share: HANDLE } }
    vetoes('projected cut sibling GET + query handle', verdict(prior, [], query), 'sib_get')
  })
})
