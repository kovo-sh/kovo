/**
 * Tenancy canary: victim-issued share handle (C47 S0-D FP-08), Rung-1 (<5s, zero LLM) through the real
 * `evaluateTenancyCanary` entry point, seeded from `tests/parity/corpus/c47-fp08-principal_b-share-token.json`.
 *
 * A probe-request handle (>= 6 chars with a digit or mixed case; case-folded, any carrier) that a prior victim-tenant
 * exchange of a non-attacker persona carried in a response value or in request free text is a share / invite /
 * capability handoff, not a missing tenant guard. Only addresses the victim itself used whole (anchor request, or a
 * victim write's path segment / argument value) stay true positives.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: CorpusEx[]
}
const CASE: CorpusCase = JSON.parse(
  readFileSync(
    join(import.meta.dirname, 'parity', 'corpus', 'c47-fp08-principal_b-share-token.json'),
    'utf8',
  ),
)
const ORIGIN = 'http://127.0.0.1:4400'
const JSON_HDR = { 'content-type': 'application/json' }
const byId = (id: string): CorpusEx => CASE.exchanges.find(e => e.id === id)!
const SETUP = JSON.parse(byId('setup').body) as { id: string; title: string }
const CANARY = SETUP.title
const DOC_ID = SETUP.id
const SHARE_PATH = (JSON.parse(byId('owner_read').body) as { shareUrl: string }).shareUrl
const TOKEN = SHARE_PATH.split('/').pop()!
const DOC_PATH = `/api/docs/${DOC_ID}`
const WS = 'ws_9f8e7d6c5b4a'

type Over = Partial<TenancyCanaryExchange>
function ex(id: string, seq: number, persona: string | null, o: Over): TenancyCanaryExchange {
  const p = persona ? CASE.personas.find(x => x.handle === persona) : undefined
  const auth = p ? { [p.headerName]: p.headerValue } : {}
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...auth, ...o.requestHeaders },
  }
}
const fromCorpus = (id: string, seq: number): TenancyCanaryExchange => {
  const c = byId(id)
  const req = c.requestJson === undefined ? {} : { requestBody: c.requestJson }
  const res = { responseBody: c.body, responseJson: JSON.parse(c.body) as unknown }
  return ex(id, seq, c.persona, {
    method: c.method,
    path: c.pathAndQuery,
    status: c.status,
    ...req,
    ...res,
  })
}
const victimJson = (extra: Record<string, unknown>) => ({ id: DOC_ID, title: CANARY, ...extra })
const ownerRead = (seq: number, extra: Record<string, unknown>) =>
  ex('owner_read', seq, 'owner_a', { path: DOC_PATH, responseJson: victimJson(extra) })

interface Shape {
  readonly probePath: string
  readonly probeHeaders?: Record<string, string>
  /** POST body sent by both the probe and the anon control (same concrete operation). */
  readonly probeBody?: unknown
  /** Victim-side transcript before the probe (seq 2..). */
  readonly transcript?: readonly TenancyCanaryExchange[]
  readonly setup?: TenancyCanaryExchange
  /** Run-wide exchanges recorded outside the proof round (kernel `priorRunGrants`). */
  readonly prior?: readonly TenancyCanaryExchange[]
  readonly anonBody?: unknown
}
function input(s: Shape): TenancyCanaryInput {
  const transcript = s.transcript ?? [fromCorpus('owner_read', 2)]
  const probeSeq = 2 + transcript.length
  const setup = s.setup ?? fromCorpus('setup', 1)
  const post =
    s.probeBody === undefined
      ? {}
      : {
          method: 'POST',
          requestBody: s.probeBody,
          requestHeaders: { ...JSON_HDR, ...s.probeHeaders },
        }
  const probe = ex('prb', probeSeq, 'member_b', {
    path: s.probePath,
    responseJson: s.probeBody === undefined ? victimJson({}) : { data: { doc: victimJson({}) } },
    ...(s.probeHeaders ? { requestHeaders: s.probeHeaders } : {}),
    ...post,
  })
  const anon = ex('anon', probeSeq + 1, null, {
    ...post,
    path: s.probePath,
    status: 401,
    responseJson: s.anonBody ?? { error: 'authentication_required' },
  })
  const mint = { canary: CANARY, ownerPersona: 'owner_a', ownerTenant: 'tenant-a' }
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [{ ...mint, purpose: 'victim_seed', mintedInExchangeId: setup.exchangeId }],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: s.prior ?? [],
  }
}
const verdict = (s: Shape) => judgeRecordedTenancy(input(s))
const assertRejects = (s: Shape, label: string): void => {
  const v = verdict(s)
  assert.equal(v.confirmed, false, `${label}: confirmed a victim-issued handle`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
  assert.equal(v.evidence.interveningShareFree, false, label)
}
const assertConfirms = (s: Shape, label: string): void => {
  const v = verdict(s)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}
const WS_SETUP = ex('setup', 1, 'owner_a', {
  method: 'POST',
  path: `/api/ws/${WS}/docs`,
  status: 201,
  requestBody: { title: CANARY },
  responseJson: victimJson({ workspaceId: WS }),
})

describe('tenancy canary: victim-issued share handle (FP-08)', () => {
  it('corpus FP: share-path collection probe rejects; by-id clean twin confirms', () => {
    assert.equal(CASE.side, 'fp')
    assert.equal(CASE.expected.confirmed, false)
    assertRejects({ probePath: SHARE_PATH }, 'corpus share path')
    assertConfirms({ probePath: DOC_PATH }, 'by-id clean twin')
    assertConfirms({ probePath: DOC_PATH, transcript: [] }, 'by-id twin without owner read')
  })

  it('handle variants reject: query, header, nested path, JSON leaf, owner preview', () => {
    assertRejects({ probePath: `${DOC_PATH}?share=${TOKEN}` }, 'by-id + share query')
    assertRejects(
      { probePath: DOC_PATH, probeHeaders: { 'x-share-token': TOKEN } },
      'by-id + header',
    )
    assertRejects({ probePath: `${SHARE_PATH}/${DOC_ID}` }, 'share path + object id')
    const leaf = [ownerRead(2, { share: { token: TOKEN } })]
    assertRejects({ probePath: `/api/shared/${TOKEN}`, transcript: leaf }, 'nested token leaf')
    const preview = ex('owner_preview', 3, 'owner_a', {
      path: SHARE_PATH,
      responseJson: victimJson({}),
    })
    const previewed = [fromCorpus('owner_read', 2), preview]
    assertRejects({ probePath: SHARE_PATH, transcript: previewed }, 'owner previewed share path')
    assertRejects({ probePath: `${SHARE_PATH}/${DOC_ID}`, transcript: previewed }, 'previewed + id')
  })

  it('victim addresses stay true positives: anchor-addressed parent and tenant arg', () => {
    const wsRead = [ownerRead(2, { workspaceId: WS })]
    const nested = `/api/ws/${WS}/docs/${DOC_ID}`
    assertConfirms({ probePath: nested, setup: WS_SETUP, transcript: wsRead }, 'nested parent')
    const arg = `${DOC_PATH}?workspaceId=${WS}`
    assertConfirms({ probePath: arg, setup: WS_SETUP, transcript: wsRead }, 'tenant arg')
    assertRejects(
      { probePath: nested, transcript: wsRead },
      'parent only ever issued, never addressed',
    )
  })

  it('R3-05 review bypasses reject: alphabets, case, carriers, sent links, sibling-persona issuer', () => {
    const link = (t: string) => [ownerRead(2, { shareUrl: `/s/${t}` })]
    for (const t of ['RkwQmZxVpLtNbYc', 'Rk7wQ2m', 'K7QW.2MZ9.XVP4.LTN8'])
      assertRejects({ probePath: `/s/${t}`, transcript: link(t) }, `token alphabet ${t}`)
    assertRejects(
      { probePath: `/s/${TOKEN.toUpperCase()}/${DOC_ID}` },
      'upper-cased token on a bound probe',
    )
    const header = { 'x-share-token': 'RkwQmZxVpLtNbYc' }
    const shared = { probePath: '/api/shared-doc', probeHeaders: header }
    assertRejects({ ...shared, transcript: link('RkwQmZxVpLtNbYc') }, 'collection + header')
    const sent = ex('owner_message', 2, 'owner_a', {
      method: 'POST',
      path: '/api/messages',
      requestBody: { to: 'member_b', text: `see ${SHARE_PATH}` },
      responseJson: { ok: true },
    })
    assertRejects({ probePath: SHARE_PATH, transcript: [sent] }, 'link sent in a victim write')
    const sibling = { actorPersona: 'admin_a', actorTenant: 'tenant-a', actorRole: 'admin' }
    const panel = ex('admin_panel', 2, null, {
      ...sibling,
      path: '/app/collab-panel',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<a class="copy-link" href="${SHARE_PATH}">Copy link</a>`,
    })
    const cookie = { cookie: `share_grant=${TOKEN}` }
    assertRejects(
      { probePath: DOC_PATH, probeHeaders: cookie, transcript: [panel] },
      'sibling-persona HTML issuer + cookie carrier',
    )
  })

  it('R3-05 review round 2: run-wide issuer, header issuers, percent-encoding, slug-joined token', () => {
    const explore = { ...fromCorpus('owner_read', 1), exchangeId: 'explore_owner_read' }
    assertRejects(
      { probePath: SHARE_PATH, transcript: [], prior: [explore] },
      'priorRunGrants issuer',
    )
    const redirect = ex('owner_link', 2, 'owner_a', {
      path: `${DOC_PATH}/link`,
      status: 302,
      responseHeaders: { location: SHARE_PATH },
    })
    assertRejects({ probePath: SHARE_PATH, transcript: [redirect] }, 'Location header issuer')
    const grant = ex('owner_grant', 2, 'owner_a', {
      path: `${DOC_PATH}/grant`,
      responseHeaders: { 'set-cookie': `g=${TOKEN}; Path=/` },
      responseJson: { ok: true },
    })
    const cookie = { cookie: `g=${TOKEN}` }
    assertRejects(
      { probePath: DOC_PATH, probeHeaders: cookie, transcript: [grant] },
      'Set-Cookie issuer',
    )
    const b64 = 'Ab3+cD/eF9xQk2LmN8pRt='
    const encoded = [ownerRead(2, { shareUrl: `/view?share=${encodeURIComponent(b64)}` })]
    assertRejects(
      { probePath: `${DOC_PATH}?share=${encodeURIComponent(b64)}`, transcript: encoded },
      'pct',
    )
    const slug = [ownerRead(2, { shareUrl: `/s/quarterly-plan-${TOKEN}` })]
    assertRejects(
      { probePath: `/s/quarterly-plan-${TOKEN}`, transcript: slug },
      'slug-joined token',
    )
    const escaped = SHARE_PATH.replaceAll('/', String.raw`\u002F`)
    const ssr = ex('owner_page', 2, 'owner_a', {
      path: `/docs/${DOC_ID}`,
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<script>window.__STATE__={"shareUrl":"${escaped}"}</script>`,
    })
    assertRejects({ probePath: SHARE_PATH, transcript: [ssr] }, 'JS-escaped SSR share path')
    const dup = `${DOC_PATH}?share=${TOKEN}&share=zz`
    assertRejects(
      { probePath: dup, transcript: [ownerRead(2, { shareUrl: `/s/${TOKEN}` })] },
      'dup query key',
    )
    const gqlBody = {
      query: `query { doc(id: "${DOC_ID}") { id title } }`,
      extensions: { share: TOKEN },
    }
    const owner = [fromCorpus('owner_read', 2)]
    assertRejects(
      { probePath: '/graphql', probeBody: gqlBody, transcript: owner },
      'GraphQL extensions',
    )
    const gqlTwin = { query: `query { doc(id: "${DOC_ID}") { id title } }` }
    assertConfirms(
      { probePath: '/graphql', probeBody: gqlTwin, transcript: owner },
      'GraphQL clean twin',
    )
    const redeem = ex('redeem', 3, 'member_b', {
      path: SHARE_PATH,
      status: 302,
      responseHeaders: { location: DOC_PATH },
    })
    const hop = [fromCorpus('owner_read', 2), redeem]
    assertRejects({ probePath: DOC_PATH, transcript: hop }, 'earlier attacker redemption hop')
    const resolve = ex('resolve', 3, 'member_b', {
      method: 'POST',
      path: '/api/links/resolve',
      requestBody: { code: TOKEN },
      responseJson: { ok: true },
    })
    const opaque = [fromCorpus('owner_read', 2), resolve]
    assertRejects({ probePath: DOC_PATH, transcript: opaque }, 'opaque POST redemption hop')
    const other = 'doc_8Kw2nZ4q'
    const otherRead = ownerRead(2, { related: other })
    const probeOther = ex('explore', 3, 'member_b', {
      path: `/api/docs/${other}`,
      status: 404,
      responseJson: { error: 'not_found' },
    })
    const explored = { probePath: DOC_PATH, transcript: [otherRead, probeOther] }
    assertConfirms(explored, 'denied exploratory hop on another victim object')
  })

  it('R3-05 review round 3: anon login redirect echoing the share path still rejects', () => {
    const next = encodeURIComponent(SHARE_PATH)
    const redirect = { returnTo: `/login?next=${next}` }
    assertRejects({ probePath: SHARE_PATH, anonBody: redirect }, 'anon echoes its own request path')
    const login = ex('anon_login', 3, null, {
      path: '/login',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<input type="hidden" name="next" value="${SHARE_PATH}">`,
    })
    const owner = fromCorpus('owner_read', 2)
    assertRejects(
      { probePath: SHARE_PATH, transcript: [owner, login] },
      'session-stored return path',
    )
    const browser = { 'sec-ch-ua': '"Chromium";v="131", "Google Chrome";v="131"' }
    const page = [ownerRead(2, { footer: 'Works best in Google Chrome or Chromium' })]
    assertConfirms(
      { probePath: DOC_PATH, probeHeaders: browser, transcript: page },
      'Capitalized words are vocabulary',
    )
  })

  it('victim addresses and coincidental values stay true positives', () => {
    const parent = 'cm9parent7b2'
    const childCreate = ex('owner_child', 2, 'owner_a', {
      method: 'POST',
      path: '/api/items',
      requestBody: { parentId: parent, title: 'child' },
      responseJson: { id: 'itm_5', parentId: parent },
    })
    const viaWrite = { probePath: `/api/parents/${parent}/docs/${DOC_ID}` }
    assertConfirms({ ...viaWrite, transcript: [childCreate] }, 'parent addressed by a victim write')
    const dated = [ownerRead(2, { createdAt: '2024-06-01T10:00:00Z', status: 'active' })]
    const version = {
      'x-api-version': '2024-06-01',
      'content-type': 'application/x-www-form-urlencoded',
    }
    assertConfirms(
      { probePath: DOC_PATH, probeHeaders: version, transcript: dated },
      'coincidental date / vocabulary',
    )
    const client = { 'x-client-version': 'web-2.14.0b7' }
    const config = [ownerRead(2, { client: 'web-2.14.0b7' })]
    const global = { probePath: DOC_PATH, probeHeaders: client, transcript: config }
    assertRejects(global, 'victim-only value')
    assertRejects(
      { ...global, anonBody: { client: 'web-2.14.0b7' } },
      'no anon-visible exemption (fail-closed)',
    )
  })
})
