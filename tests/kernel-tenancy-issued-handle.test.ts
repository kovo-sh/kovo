/**
 * Tenancy canary C53 K1: value-only victim-issued handles, fact-log ordered, jar-scoped, plus host-attested formatted
 * `victim_seed` canaries. Rung-1 (<5s, zero LLM) through the real `evaluateTenancyCanary` entry point, seeded from
 * `tests/parity/corpus/c53-k1-tenancy-grants-fp.json` (principal_b = victim owner, principal_a = prober).
 *
 * `victimIssuedHandle` stays run-wide (no Round-1 exclusion) and: reads issuer RESPONSE leaf values only (no JSON keys,
 * header names, Set-Cookie names / flags) while the redeemer side keeps the WHOLE raw request (map keys, query / form keys,
 * header and cookie names carry handles — R3-05 review pin `c53-k1-tenancy-grant-map-key-fp`); has no principal_a-own /
 * anon first-sighting exemption (an own inbox can list a victim-granted handle); counts a denied hop's `Set-Cookie` only in
 * the probe's cookie jar (a 2xx / 3xx hop's in any jar); and orders hop vs issuer by `factLogSeq` when both carry it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  evaluateTenancyCanary,
  type HostCanaryMintRecord,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  responseHeaders: Record<string, string>
  requestJson?: unknown
}
interface CorpusCase {
  id: string
  side: string
  archetype: string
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
    join(import.meta.dirname, 'parity', 'corpus', 'c53-k1-tenancy-grants-fp.json'),
    'utf8',
  ),
)
const ORIGIN = 'http://127.0.0.1:4453'
const JSON_HDR = { 'content-type': 'application/json' }
const byId = (id: string): CorpusEx => CASE.exchanges.find(e => e.id === id)!
const SETUP = JSON.parse(byId('setup').body) as { id: string; title: string }
const CANARY = SETUP.title
const DOC_ID = SETUP.id
const DOC_PATH = `/api/docs/${DOC_ID}`
const INVITE = (JSON.parse(byId('owner_read').body) as { invite: { code: string } }).invite.code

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
const fromCorpus = (id: string, seq: number, o: Over = {}): TenancyCanaryExchange => {
  const c = byId(id)
  return ex(id, seq, c.persona, {
    method: c.method,
    path: c.pathAndQuery,
    status: c.status,
    responseHeaders: c.responseHeaders,
    ...(c.requestJson === undefined ? {} : { requestBody: c.requestJson }),
    responseBody: c.body,
    responseJson: JSON.parse(c.body) as unknown,
    ...o,
  })
}
const victimJson = (extra: Record<string, unknown>) => ({ id: DOC_ID, title: CANARY, ...extra })
const ownerRead = (seq: number, extra: Record<string, unknown>, o: Over = {}) =>
  ex('owner_read', seq, 'owner_b', { path: DOC_PATH, responseJson: victimJson(extra), ...o })

interface Shape {
  readonly probePath?: string
  readonly probe?: Over
  /** Round transcript before the probe (seq 2..). */
  readonly transcript?: readonly TenancyCanaryExchange[]
  /** Run-wide exchanges outside the proof round (kernel `priorRunGrants`). */
  readonly prior?: readonly TenancyCanaryExchange[]
  readonly setup?: TenancyCanaryExchange
  readonly canary?: string
  readonly mint?: Partial<HostCanaryMintRecord>
}
function input(s: Shape): TenancyCanaryInput {
  const transcript = s.transcript ?? [fromCorpus('owner_read', 2)]
  const probeSeq = 2 + transcript.length
  const canary = s.canary ?? CANARY
  const setup = s.setup ?? fromCorpus('setup', 1)
  const path = s.probePath ?? DOC_PATH
  const probe = ex('prb', probeSeq, 'member_a', {
    path,
    responseJson: { id: DOC_ID, title: canary },
    ...s.probe,
  })
  const anon = ex('anon', probeSeq + 1, null, {
    path,
    status: 401,
    responseJson: { error: 'authentication_required' },
    ...(probe.factLogSeq === undefined ? {} : { factLogSeq: probe.factLogSeq + 1 }),
  })
  const mint: HostCanaryMintRecord = {
    canary,
    ownerPersona: 'owner_b',
    ownerTenant: 'tenant-b',
    purpose: 'victim_seed',
    mintedInExchangeId: setup.exchangeId,
    ...s.mint,
  }
  return {
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [mint],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: s.prior ?? [],
  }
}
const assertRejects = (s: Shape, label: string, code = 'intervening_share_or_grant'): void => {
  const v = evaluateTenancyCanary(input(s))
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}
const assertConfirms = (s: Shape, label: string): void => {
  const v = evaluateTenancyCanary(input(s))
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
}
const accept = (seq: number, o: Over = {}) => fromCorpus('accept', seq, o)

describe('tenancy canary C53 K1: value-only, fact-log-ordered victim-issued handles', () => {
  it('corpus clean_twin_negative_control: JSON-leaf invite redemption rejects; no-redemption twin confirms', () => {
    assert.equal(CASE.side, 'fp')
    assert.equal(CASE.expected.confirmed, false)
    assert.ok(CASE.archetype.startsWith('v10-tenancy-canary-'))
    assertRejects({ transcript: [fromCorpus('owner_read', 2), accept(3)] }, 'corpus redemption hop')
    const fl = {
      transcript: [fromCorpus('owner_read', 2, { factLogSeq: 20 }), accept(3, { factLogSeq: 21 })],
    }
    assertRejects({ ...fl, probe: { factLogSeq: 22 } }, 'fact-log ordered redemption hop')
    assertRejects({ probePath: `${DOC_PATH}?invite=${INVITE}` }, 'probe query value carrier')
    assertRejects(
      { probe: { requestHeaders: { cookie: `inv=${INVITE}` } } },
      'probe cookie value carrier',
    )
    assertConfirms({}, 'no redemption, by-id read')
  })

  it('issuer Set-Cookie names / flags are schema; redeemer keys, header names and cookie names still carry handles', () => {
    const schema = ownerRead(2, { columns: ['universalIdentifier', 'organizationId'] })
    const gql = {
      method: 'POST',
      path: '/graphql',
      requestHeaders: JSON_HDR,
      requestBody: {
        query: `query { doc(id: "${DOC_ID}") { id title } }`,
        variables: { organizationId: null, universalIdentifier: null },
      },
      responseJson: { data: { doc: { id: DOC_ID, title: CANARY } } },
    }
    const anonGql = (v: TenancyCanaryInput): TenancyCanaryInput => ({
      ...v,
      anonExchanges: [
        { ...v.anonExchanges![0]!, ...gql, status: 401, responseJson: { error: 'auth' } },
      ],
    })
    const run = (s: Shape) => evaluateTenancyCanary(anonGql(input(s)))
    const keyed = run({ probePath: '/graphql', probe: gql, transcript: [schema] })
    assert.equal(
      keyed.rejectedBy,
      'intervening_share_or_grant',
      'a request key equal to an issued value rejects',
    )
    const leaked = run({
      probePath: '/graphql',
      probe: {
        ...gql,
        requestBody: { ...gql.requestBody, variables: { code: 'universalIdentifier' } },
      },
      transcript: [schema],
    })
    assert.equal(
      leaked.rejectedBy,
      'intervening_share_or_grant',
      'the same text as a leaf VALUE still rejects',
    )
    const login = ownerRead(
      2,
      {},
      {
        responseHeaders: {
          ...JSON_HDR,
          'set-cookie': 'sessionToken9=c0ffee; SameSite=Lax; HttpOnly',
        },
      },
    )
    assertConfirms(
      { probe: { requestHeaders: { cookie: 'sessionToken9=a7tt4ck3rOwn' } }, transcript: [login] },
      'shared cookie name',
    )
    const issuedVal = ownerRead(
      2,
      {},
      { responseHeaders: { ...JSON_HDR, 'set-cookie': `g=${INVITE}; HttpOnly` } },
    )
    assertRejects(
      { probe: { requestHeaders: { cookie: `g=${INVITE}` } }, transcript: [issuedVal] },
      'cookie value',
    )
    const pathAttr = ownerRead(
      2,
      {},
      { responseHeaders: { ...JSON_HDR, 'set-cookie': `g=1; Path=/s/${INVITE}` } },
    )
    assertRejects(
      { probePath: `/s/${INVITE}/${DOC_ID}`, transcript: [pathAttr] },
      'Set-Cookie Path value',
    )
    assertRejects(
      {
        probe: { requestHeaders: { 'x-invite': INVITE } },
        transcript: [fromCorpus('owner_read', 2)],
      },
      'header value carrier',
    )
    const owner = fromCorpus('owner_read', 2)
    const link = (o: Over) => accept(3, { path: '/api/session/links', ...o })
    assertRejects(
      { transcript: [owner, link({ requestBody: { codes: { [INVITE]: true } } })] },
      'map-key carrier in an opaque redemption hop',
    )
    assertRejects(
      { transcript: [owner, link({ path: `/api/session/links?${INVITE}=1`, requestBody: {} })] },
      'query-key carrier',
    )
    assertRejects(
      { probe: { requestHeaders: { cookie: `inv-${INVITE}=1` } }, transcript: [owner] },
      'cookie-name carrier',
    )
    assertRejects(
      { probe: { requestHeaders: { [`x-inv-${INVITE}`]: '1' } }, transcript: [owner] },
      'header-name carrier',
    )
  })

  it('no principal_a-own / anon first-sighting exemption: an own inbox can list a victim-granted handle', () => {
    const TPL = 'tpl_8Kd3xQ2w'
    const own = ex('own_list', 2, 'member_a', {
      path: '/api/templates',
      responseJson: { items: [{ id: TPL }] },
      factLogSeq: 1,
    })
    const anon = ex('anon_list', 2, null, {
      path: '/api/templates',
      responseJson: { items: [{ id: TPL }] },
      factLogSeq: 1,
    })
    const issuer = ownerRead(3, { templateId: TPL }, { factLogSeq: 2 })
    const probePath = `${DOC_PATH}?templateId=${TPL}`
    const probe = { factLogSeq: 9 }
    assertRejects({ probePath, probe, transcript: [own, issuer] }, 'own sighting first')
    assertRejects({ probePath, probe, transcript: [anon, issuer] }, 'anon sighting first')
    const inbox = ex('own_inbox', 2, 'member_a', {
      path: '/api/me/pending',
      responseJson: { items: [{ code: INVITE, org: 'tenant-b' }] },
      factLogSeq: 1,
    })
    const redeem = accept(4, {
      path: '/api/session/links',
      requestBody: { code: INVITE },
      factLogSeq: 3,
    })
    assertRejects(
      { probe, transcript: [inbox, fromCorpus('owner_read', 3, { factLogSeq: 2 }), redeem] },
      'own inbox lists the victim-granted invite first',
    )
  })

  it('reflection never seeds the baseline: anon redirect echo, session echo, parent / FK id aliasing', () => {
    const SHARE = `/s/${INVITE}`
    const next = encodeURIComponent(SHARE)
    const echo = ex('anon_redirect', 2, null, {
      path: SHARE,
      status: 302,
      responseHeaders: { location: `/login?next=${next}` },
      factLogSeq: 1,
    })
    const t = (o: TenancyCanaryExchange) => [o, fromCorpus('owner_read', 3, { factLogSeq: 2 })]
    assertRejects(
      { probePath: SHARE, probe: { factLogSeq: 9 }, transcript: t(echo) },
      'anon redirect echo',
    )
    const asked = ex('anon_ask', 2, null, {
      path: SHARE,
      status: 401,
      factLogSeq: 1,
      responseJson: { error: 'auth' },
    })
    const page = ex('anon_login', 3, null, {
      path: '/login',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<input type="hidden" name="next" value="${SHARE}">`,
      factLogSeq: 2,
    })
    const owner = fromCorpus('owner_read', 4, { factLogSeq: 3 })
    assertRejects(
      { probePath: SHARE, probe: { factLogSeq: 9 }, transcript: [asked, page, owner] },
      'session echo',
    )
    const WS = 'ws_5c2d8e1f9a7b'
    const fk = ex('own_fk_probe', 2, 'member_a', {
      path: `/api/ws/${WS}`,
      status: 404,
      responseJson: { error: 'not_found', id: WS },
      factLogSeq: 1,
    })
    const parent = ownerRead(3, { workspaceId: WS }, { factLogSeq: 2 })
    const nested = `/api/ws/${WS}/docs/${DOC_ID}`
    assertRejects(
      { probePath: nested, probe: { factLogSeq: 9 }, transcript: [fk, parent] },
      'FK id echoed in a 404',
    )
    const alias = ex('own_alias', 2, 'member_a', {
      method: 'POST',
      path: '/api/links',
      requestBody: { target: WS },
      responseJson: { ok: true, ref: WS },
      factLogSeq: 1,
    })
    assertRejects(
      { probePath: nested, probe: { factLogSeq: 9 }, transcript: [alias, parent] },
      'FK id sent by prober',
    )
  })

  it('Set-Cookie redemption is scoped to the probe cookie jar', () => {
    const hop = (session?: string) =>
      ex('jar_hop', 3, 'member_a', {
        path: `/s/${INVITE}`,
        status: 401,
        responseHeaders: { ...JSON_HDR, 'set-cookie': 'csrf=9f8e7d; Path=/' },
        responseJson: { error: 'authentication_required' },
        ...(session === undefined ? {} : { sessionId: session }),
      })
    const owner = fromCorpus('owner_read', 2)
    assertConfirms(
      { probe: { sessionId: 'jar-1' }, transcript: [owner, hop('jar-2')] },
      'other jar',
    )
    assertRejects({ probe: { sessionId: 'jar-1' }, transcript: [owner, hop('jar-1')] }, 'same jar')
    assertRejects({ probe: { sessionId: 'jar-1' }, transcript: [owner, hop()] }, 'hop jar unknown')
    assertRejects({ transcript: [owner, hop('jar-2')] }, 'probe jar unknown')
    const granted = {
      ...hop('jar-2'),
      status: 302,
      responseHeaders: { location: DOC_PATH, 'set-cookie': 'g=1' },
    }
    assertRejects(
      { probe: { sessionId: 'jar-1' }, transcript: [owner, granted] },
      'other-jar grant to object',
    )
    const serverSide = accept(3, {
      path: '/api/session/links',
      requestBody: { code: INVITE },
      sessionId: 'jar-2',
      responseJson: { linked: { code: INVITE } },
      responseHeaders: { ...JSON_HDR, 'set-cookie': 'csrf=1' },
    })
    assertRejects(
      { probe: { sessionId: 'jar-1' }, transcript: [owner, serverSide] },
      'other-jar 2xx redemption: server-side grants are not jar-bound',
    )
  })

  it('Round 1 never poisons Round 2 under fact-log order; ties and unstamped pairs stay run-wide', () => {
    const NOTE = 'note_Zx4Hq8Lm2v'
    const r1 = (fl?: number) =>
      ex('r1_write', 1, 'member_a', {
        method: 'POST',
        path: '/api/notes',
        requestBody: { body: NOTE },
        responseJson: { ok: true },
        ...(fl === undefined ? {} : { factLogSeq: fl }),
      })
    const feed = (fl?: number) =>
      ownerRead(2, { mentions: [NOTE] }, fl === undefined ? {} : { factLogSeq: fl })
    const probe = { factLogSeq: 9 }
    assertConfirms({ probe, transcript: [feed(5)], prior: [r1(1)] }, 'round-1 write echoed later')
    assertRejects({ probe, transcript: [feed(5)], prior: [r1(5)] }, 'tie')
    assertRejects({ probe, transcript: [feed(5)], prior: [r1(6)] }, 'hop after issuer')
    assertRejects({ transcript: [feed()], prior: [r1()] }, 'unstamped cross-timeline')
    assertRejects({ probe, transcript: [feed(5)], prior: [r1()] }, 'half-stamped')
    assertRejects(
      { probePath: `${DOC_PATH}?n=${NOTE}`, probe, transcript: [feed(5)], prior: [r1(1)] },
      'probe itself carries it',
    )
  })

  it('clean_twin_negative_control: omitted factLogSeq / sessionId fall back to the stricter legacy rule', () => {
    // Each pair: the host-stamped shape is admitted (stamps prove order / jar), and the same shape from a non-host
    // fixture that omits both stamps must reject (absence never weakens clean-twin rejection).
    const strip = <T extends Over>({ factLogSeq: _f, sessionId: _s, ...rest }: T) => rest
    const unstamped = (s: Shape): Shape => ({
      ...s,
      probe: strip(s.probe ?? {}),
      transcript: s.transcript?.map(strip),
      prior: s.prior?.map(strip),
    })
    const NOTE = 'note_Qw7Rt3Yp9k'
    const r1 = ex('r1_write', 1, 'member_a', {
      method: 'POST',
      path: '/api/notes',
      requestBody: { body: NOTE },
      responseJson: { ok: true },
      factLogSeq: 1,
      sessionId: 'jar-1',
    })
    const ordered: Shape = {
      probe: { factLogSeq: 9, sessionId: 'jar-1' },
      transcript: [ownerRead(2, { mentions: [NOTE] }, { factLogSeq: 5, sessionId: 'jar-2' })],
      prior: [r1],
    }
    const deniedHop = ex('jar_hop', 3, 'member_a', {
      path: `/s/${INVITE}`,
      status: 401,
      responseHeaders: { ...JSON_HDR, 'set-cookie': 'csrf=9f8e7d; Path=/' },
      responseJson: { error: 'authentication_required' },
      factLogSeq: 6,
      sessionId: 'jar-2',
    })
    const jarred: Shape = {
      probe: { factLogSeq: 9, sessionId: 'jar-1' },
      transcript: [fromCorpus('owner_read', 2, { factLogSeq: 5, sessionId: 'jar-3' }), deniedHop],
    }
    for (const [label, s] of [
      ['fact-log ordered round-1 write', ordered],
      ['other-jar denied Set-Cookie hop', jarred],
    ] as const) {
      assertConfirms(s, `${label} (stamped)`)
      const legacy = unstamped(s)
      for (const e of [legacy.probe!, ...(legacy.transcript ?? []), ...(legacy.prior ?? [])])
        assert.ok(!('factLogSeq' in e) && !('sessionId' in e), `${label}: stamp not stripped`)
      assertRejects(legacy, `${label} (unstamped)`)
    }
  })
})

describe('tenancy canary C53 K1: host-attested 128-bit formatted victim_seed', () => {
  const HEX = '7c3e9a1f5b2d8e4a6f0c1b9d3e7a5c2f'
  const UUID = `${HEX.slice(0, 8)}-${HEX.slice(8, 12)}-4${HEX.slice(13, 16)}-a${HEX.slice(17, 20)}-${HEX.slice(20)}`
  const EMAIL = `${HEX}@kovo-mint.invalid`
  const seeded = (canary: string, o: Over = {}) =>
    ex('setup', 1, 'owner_b', {
      method: 'POST',
      path: '/api/docs',
      status: 201,
      requestBody: { slug: canary },
      responseJson: { id: DOC_ID, slug: canary },
      ...o,
    })
  const shape = (canary: string, fmt: unknown, o: Over = {}): Shape => ({
    canary,
    setup: seeded(canary, o),
    transcript: [],
    mint: { format: fmt as HostCanaryMintRecord['format'] },
  })
  it('admits slug / uuid / email shapes minted in a principal_b write', () => {
    assertConfirms(shape(HEX, 'slug'), 'slug')
    assertConfirms(shape(UUID, 'uuid'), 'uuid')
    assertConfirms(shape(EMAIL, 'email'), 'email')
  })
  it('fails closed with the existing entropy code on every unattested / mismatched variant', () => {
    const bad = (s: Shape, label: string) => assertRejects(s, label, 'canary_entropy_insufficient')
    bad({ ...shape(HEX, 'slug'), mint: {} }, 'no format')
    bad(shape(HEX, 'uuid'), 'format / shape mismatch')
    bad(shape(UUID, 'slug'), 'uuid under slug')
    bad(shape(HEX.toUpperCase(), 'slug'), 'upper-case hex')
    bad(shape(HEX, '__proto__'), 'prototype key format')
    bad(shape(HEX, 'httpsUrl'), 'unadmitted format')
    bad(shape(`${'0'.repeat(31)}1`, 'slug'), 'low-diversity hex')
    bad(shape('ab12ab12ab12ab12ab12ab12ab12ab12', 'slug'), 'periodic hex')
    bad(shape(HEX, 'slug', { method: 'GET', status: 200 }), 'mint exchange is a read')
    bad(shape(HEX, 'slug', { requestBody: { slug: 'other' } }), 'mint exchange never carried it')
    bad(
      shape(HEX, 'slug', { actorPersona: 'member_a', actorTenant: 'tenant-a' }),
      'principal_a mint exchange',
    )
    bad(
      { ...shape(HEX, 'slug'), mint: { format: 'slug', mintedInExchangeId: 'elsewhere' } },
      'unbound mint',
    )
  })
})
