/**
 * Tenancy canary C53 K1: value-only victim-issued handles, fact-log ordered; formatted `victim_seed`s are
 * never admitted. Rung-1 (<5s, zero LLM) through the real `evaluateTenancyCanary` entry point, seeded from
 * `tests/parity/corpus/c53-k1-tenancy-grants-fp.json` (principal_b = victim owner, principal_a = prober).
 *
 * `victimIssuedHandle` stays run-wide (no Round-1 exclusion) and: reads issuer RESPONSE leaf values only (no JSON keys,
 * header names, Set-Cookie names / flags) while the redeemer side keeps the WHOLE raw request (map keys, query / form keys,
 * header and cookie names carry handles — R3-05 review pin `c53-k1-tenancy-grant-map-key-fp`); has no principal_a-own /
 * anon first-sighting exemption (an own inbox can list a victim-granted handle); counts every hop's `Set-Cookie` in any
 * cookie jar (no jar scoping, pmr-719520888774); and orders hop vs issuer by `factLogSeq` when both carry it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { anonymousReadRound } from './helpers/anonymous-read-round.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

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
  const v = judgeRecordedGrants(input(s))
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}
const assertConfirms = (s: Shape, label: string): void => {
  const v = judgeRecordedGrants(input(s))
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
    const run = (s: Shape) => judgeRecordedGrants(anonGql(input(s)))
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

  it('Set-Cookie redemption is never jar-scoped: a stray session stamp cannot exempt a hop (pmr-719520888774)', () => {
    // No production builder stamps a cookie-jar id on TenancyCanaryExchange, and a denied hop's cookie can be copied into the
    // probe by hand, so every hop's Set-Cookie counts in any jar. A stamp the kernel does not declare must never re-open the
    // removed jar scoping (the other-jar denied hop below confirmed while `sessionId` was read).
    const stamp = <T extends object>(o: T, session: string): T =>
      Object.assign({ ...o }, { sessionId: session })
    const hop = ex('jar_hop', 3, 'member_a', {
      path: `/s/${INVITE}`,
      status: 401,
      responseHeaders: { ...JSON_HDR, 'set-cookie': 'csrf=9f8e7d; Path=/' },
      responseJson: { error: 'authentication_required' },
    })
    const owner = fromCorpus('owner_read', 2)
    const probe = stamp({}, 'jar-1')
    assertRejects({ probe, transcript: [owner, stamp(hop, 'jar-2')] }, 'other-jar denied hop')
    assertRejects({ probe, transcript: [owner, stamp(hop, 'jar-1')] }, 'same-jar denied hop')
    assertRejects({ transcript: [owner, hop] }, 'unstamped denied hop')
    const granted = {
      ...hop,
      status: 302,
      responseHeaders: { location: DOC_PATH, 'set-cookie': 'g=1' },
    }
    assertRejects(
      { probe, transcript: [owner, stamp(granted, 'jar-2')] },
      'other-jar grant to object',
    )
    const serverSide = accept(3, {
      path: '/api/session/links',
      requestBody: { code: INVITE },
      responseJson: { linked: { code: INVITE } },
      responseHeaders: { ...JSON_HDR, 'set-cookie': 'csrf=1' },
    })
    assertRejects(
      { probe, transcript: [owner, stamp(serverSide, 'jar-2')] },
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

  it('run-wide issuer vs round hop: host fact-log order, never raw seq, orders the pair (C53-K1-PMR-85F73E46)', () => {
    // Mirror of the round-1 case (corpus pin `c53-k1-pmr-r305-run-wide-issuer-round-hop-fp`): a sibling's run-log owner
    // read (raw seq 9) lists the code, and a neutral round GET hop (raw seq 2) carries it. `factLogSeq` is produced by
    // `prove-prior-run-grants.ts` (e6e8200c0); comparing the two raw seqs would call the hop earlier and confirm.
    const issuer = (fl?: number) =>
      ownerRead(
        9,
        { invites: [{ code: INVITE, status: 'accepted' }] },
        fl === undefined ? {} : { factLogSeq: fl },
      )
    const hop = (fl?: number) =>
      ex('hop', 2, 'member_a', {
        path: `/api/links/${INVITE}`,
        responseJson: { ok: true },
        ...(fl === undefined ? {} : { factLogSeq: fl }),
      })
    const probe = { factLogSeq: 9 }
    assertRejects(
      { probe, transcript: [hop(3)], prior: [issuer(2)] },
      'issuer earlier in the fact log',
    )
    assertRejects({ probe, transcript: [hop(2)], prior: [issuer(2)] }, 'tie')
    assertRejects({ transcript: [hop()], prior: [issuer()] }, 'unstamped cross-timeline')
    assertRejects({ probe, transcript: [hop(3)], prior: [issuer()] }, 'half-stamped')
    assertConfirms(
      { probe, transcript: [hop(1)], prior: [issuer(2)] },
      'hop earlier in the fact log',
    )
    assertConfirms({ probe, transcript: [], prior: [issuer(2)] }, 'hop dropped (load-bearing)')
  })

  it('clean_twin_negative_control: omitted factLogSeq falls back to the stricter legacy rule', () => {
    // The host-stamped shape is admitted (stamps prove order), and the same shape from a non-host fixture that omits the
    // stamp must reject (absence never weakens clean-twin rejection).
    const strip = <T extends Over>({ factLogSeq: _f, ...rest }: T) => rest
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
    })
    const ordered: Shape = {
      probe: { factLogSeq: 9 },
      transcript: [ownerRead(2, { mentions: [NOTE] }, { factLogSeq: 5 })],
      prior: [r1],
    }
    for (const [label, s] of [['fact-log ordered round-1 write', ordered]] as const) {
      assertConfirms(s, `${label} (stamped)`)
      const legacy = unstamped(s)
      for (const e of [legacy.probe!, ...(legacy.transcript ?? []), ...(legacy.prior ?? [])])
        assert.ok(!('factLogSeq' in e), `${label}: stamp not stripped`)
      assertRejects(legacy, `${label} (unstamped)`)
    }
  })
})

// pmr-23f69465a817: no host producer stamps a formatted `victim_seed` (`hostMintLedgerOf` drops formatted prove mints; they
// settle only as read-mode `victim_baseline_id`s), so the kernel has no formatted-seed admission arm. A stray `format` key on
// a mint record must never relax the 128-bit `kovo_tc_` seed requirement, even with an otherwise perfect owner-write mint.
describe('tenancy canary: formatted victim_seed never admitted (no host producer)', () => {
  const HEX = '7c3e9a1f5b2d8e4a6f0c1b9d3e7a5c2f'
  const UUID = `${HEX.slice(0, 8)}-${HEX.slice(8, 12)}-4${HEX.slice(13, 16)}-a${HEX.slice(17, 20)}-${HEX.slice(20)}`
  const EMAIL = `${HEX}@kovo-mint.invalid`
  /** The confirming anonymous read with every sight of its seed replaced by `canary`, minted with a stray `format`. */
  const formattedSeed = (canary: string, format: string): TenancyCanaryInput => {
    const round = anonymousReadRound()
    const input = JSON.parse(
      JSON.stringify(round).replaceAll(round.victimCanary, canary),
    ) as TenancyCanaryInput
    return { ...input, hostMintLedger: input.hostMintLedger.map(m => ({ ...m, format })) }
  }
  it('rejects slug / uuid / email seeds minted in a principal_b write with the entropy code', () => {
    for (const [canary, format] of [
      [HEX, 'slug'],
      [UUID, 'uuid'],
      [EMAIL, 'email'],
    ] as const) {
      const v = evaluateAnonymousPrivateRead(formattedSeed(canary, format))
      assert.equal(v.confirmed, false, format)
      assert.equal(v.rejectedBy, 'canary_entropy_insufficient', `${format}: ${v.reason}`)
    }
    const seed = evaluateAnonymousPrivateRead(formattedSeed(`kovo_tc_${HEX}`, 'slug'))
    assert.equal(seed.confirmed, true, seed.reason)
  })
})

// GRAPHAPP-TENANCY-ANON-HASH: a token an unauthenticated response rendered strictly before every possible issuer hop (host
// fact-log order), never sent by any request at or before that response, is public — but ONLY when a non-probe RFC 9110 / 9111
// public static subresource hop (shared-cacheable GET / HEAD script / style / font / media, no cookie, no redirect) carries
// it. The probe itself and every other hop (HTML / 302 / Set-Cookie join links, uncached JSONP, POST redeems) still reject.
// Victim-side public static subresources issue only to static redeemer hops. Host-minted canaries never count as handles.
describe('tenancy canary: pre-issuance anonymous public token + host-minted skip (GRAPHAPP-TENANCY-ANON-HASH)', () => {
  const HASH_CASE: CorpusCase = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', 'c53-tenancy-anon-after-issue-echo-fp.json'),
      'utf8',
    ),
  )
  const H = '7d1e94c2b8a6f053'
  const ASSET = `/public/build/app.${H}.js`
  const CACHED = {
    'content-type': 'application/javascript; charset=utf-8',
    'cache-control': 'public, max-age=31536000, immutable',
    vary: 'Accept-Encoding',
  }
  const fl = (n?: number): Over => (n === undefined ? {} : { factLogSeq: n })
  const page = (n?: number, o: Over = {}) =>
    ex('anon_page', 2, null, {
      path: '/login',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<html><script src="${ASSET}"></script></html>`,
      ...fl(n),
      ...o,
    })
  const issuer = (n?: number) => ownerRead(3, { bundle: ASSET }, fl(n))
  const setup = (n?: number) => fromCorpus('setup', 1, fl(n))
  /** principal_a's shared-cacheable static asset GET (redeemer-side hop carrying the hash in its path). */
  const asset = (n?: number, o: Over = {}) =>
    ex('asset_get', 2, 'member_a', {
      path: ASSET,
      responseHeaders: CACHED,
      responseBody: 'export const v = 1',
      ...fl(n),
      ...o,
    })
  const probe = { factLogSeq: 9 }
  const shape = (
    before: readonly TenancyCanaryExchange[],
    s: Partial<Shape> = {},
    after: readonly TenancyCanaryExchange[] = [asset(5)],
  ): Shape => ({
    setup: setup(2),
    probe,
    transcript: [...before, issuer(3), ...after].map((e, i) => ({ ...e, seq: 2 + i })),
    ...s,
  })

  it('corpus pin rejects; its clean twin (anon page before every issuer hop, static asset hop) confirms', () => {
    assert.equal(HASH_CASE.side, 'fp')
    assert.equal(HASH_CASE.expected.confirmed, false)
    const pg = HASH_CASE.exchanges.find(e => e.id === 'anon_page')!
    assert.ok(pg.persona === null && pg.body.includes(ASSET), 'corpus anon page renders the asset')
    assert.ok(
      byIdIn(HASH_CASE, 'owner_read').body.includes(ASSET),
      'corpus issuer carries the asset',
    )
    assertRejects(shape([page(4)]), 'anon page after issuance (corpus shape)')
    assertConfirms(shape([page(1)]), 'anon page strictly before every issuer hop')
    assertConfirms(
      shape([page(1)], {}, [asset(5, { method: 'HEAD', responseBody: '' })]),
      'HEAD static asset',
    )
    assertConfirms(
      shape([page(1)], {}, [
        asset(5, {
          responseHeaders: { 'content-type': 'font/woff2', 'cache-control': 'max-age=600, public' },
        }),
      ]),
      'font/* static asset',
    )
    assertRejects(
      shape([page(1)], {}, [asset()]),
      'unstamped static asset request counts as earlier',
    )
  })

  it('the probe never takes the exemption: a probe-carried pre-run public token rejects', () => {
    const carry = { factLogSeq: 9, requestHeaders: { 'x-app-build': H } }
    assertRejects(shape([page(1)], { probe: carry }, []), 'probe header carries the hash')
    assertRejects(shape([page(1)], { probe: carry }), 'probe carries it next to a static asset hop')
    assertRejects(
      shape([page(1)], { probePath: `${DOC_PATH}?build=${H}` }, []),
      'probe query carries the hash',
    )
  })

  it('only RFC 9110 / 9111 public static subresource hops exempt; join links and uncached scripts reject', () => {
    const hop = (o: Over, label: string) =>
      assertRejects(shape([page(1)], {}, [asset(5, o)]), label)
    hop({ responseHeaders: { 'content-type': 'application/javascript' } }, 'uncached JSONP script')
    for (const cc of [
      'private, max-age=600',
      'public, no-cache',
      'public, no-store',
      'public, must-revalidate',
      'immutable, max-age=0',
      'public, max-age=0, no-cache',
      'public, s-maxage=0',
      'public, max-age=soon',
      'max-age=600',
    ])
      hop({ responseHeaders: { ...CACHED, 'cache-control': cc } }, `cache-control ${cc}`)
    for (const vary of ['*', 'Cookie', 'Authorization', 'Accept-Encoding, X-Api-Token'])
      hop({ responseHeaders: { ...CACHED, vary } }, `vary ${vary}`)
    hop({ responseHeaders: { ...CACHED, 'content-type': 'text/html' } }, 'GET HTML join link')
    hop({ responseHeaders: { ...CACHED, 'content-type': 'application/json' } }, 'JSON response')
    hop(
      { responseHeaders: { ...CACHED, 'content-type': 'application/javascript, text/html' } },
      'two media types',
    )
    hop(
      { status: 302, responseHeaders: { ...CACHED, location: '/team' }, responseBody: '' },
      '302 join link',
    )
    hop({ responseHeaders: { ...CACHED, location: '/team' } }, '200 with Location')
    hop({ responseHeaders: { ...CACHED, 'set-cookie': 'sid=k8Qz2mPw9; Path=/' } }, 'Set-Cookie')
    hop({ method: 'POST', requestBody: { join: true } }, 'POST redeem')
    hop({ path: `${ASSET}?_method=POST` }, 'method override')
    hop({ requestBody: 'join=1' }, 'GET with a request body')
    hop(
      { responseBody: `export const doc = "${DOC_ID}"` },
      'static asset pointing at the victim object',
    )
    // Non-static principal_a hops sending the pre-run public token after the anon page are handoffs too.
    const sent = ex('prober_hop', 2, 'member_a', {
      path: '/api/ping',
      requestHeaders: { 'x-app-build': H },
      responseJson: { ok: true },
      factLogSeq: 4,
    })
    assertRejects(shape([page(1)], {}, [sent]), 'JSON hop sends it after the anon page')
  })

  it('fact-log order is strict and fail-closed: ties, unstamped anon, unstamped issuer all reject', () => {
    assertRejects(shape([page(2)]), 'anon page ties the earliest issuer hop (setup)')
    assertRejects(shape([page(3)]), 'anon page ties the issuing read')
    assertRejects(shape([page()]), 'unstamped anon page')
    assertRejects(shape([page(1)], { setup: setup() }), 'unstamped issuer hop (setup)')
    assertRejects(
      shape([page(1), ex('peer_b', 2, 'owner_b', { path: '/api/me', responseJson: { ok: true } })]),
      'unstamped victim-side hop voids the rule',
    )
  })

  it('echoes never exempt: redirect echo, session echo, prober / unstamped request sent it first', () => {
    const redirect = page(1, {
      path: ASSET,
      status: 302,
      responseHeaders: { location: `/login?next=${encodeURIComponent(ASSET)}` },
      responseBody: '',
    })
    assertRejects(shape([redirect]), 'anon redirect echo (own request carried it)')
    const ask = ex('anon_ask', 2, null, {
      path: ASSET,
      status: 401,
      responseJson: { error: 'auth' },
      factLogSeq: 0,
    })
    assertRejects(shape([ask, page(1)]), 'anon session echo')
    const sent = (n?: number) =>
      ex('prober_hop', 2, 'member_a', {
        path: '/api/ping',
        requestHeaders: { 'x-app-build': H },
        responseJson: { ok: true },
        ...fl(n),
      })
    assertRejects(shape([sent(0), page(1)]), 'principal_a request sent it before the anon page')
    assertRejects(shape([sent(1), page(1)]), 'principal_a request ties the anon page')
    assertRejects(shape([sent(), page(1)]), 'unstamped request sent it')
    assertConfirms(shape([page(1)], {}, [asset(4)]), 'static asset hop after the anon page')
  })

  it('only unauthenticated sightings exempt: principal_a-own and credentialed public-persona hops reject', () => {
    const own = ex('own_page', 2, 'member_a', {
      path: '/login',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<script src="${ASSET}"></script>`,
      factLogSeq: 1,
    })
    assertRejects(shape([own]), 'principal_a-own sighting first (C53-K1-OWN-FIRST-SIGHTING)')
    assertRejects(
      shape([page(1, { credentialFingerprint: 'cred_9b1f' })]),
      'credentialed anon-labelled hop',
    )
    const svc = page(1, { exchangeId: 'svc_page', actorPersona: 'svc_admin' })
    assertRejects(shape([svc]), 'tenantless named persona is an issuer, never anonymous')
  })

  it('victim-side public static subresources issue only to static redeemer hops; the probe and other hops reject', () => {
    const T = 'cfgR7m2Kx9Qw4'
    const cfg = (o: Over = {}) =>
      ex('owner_asset', 2, 'owner_b', {
        path: '/public/build/config.js',
        responseHeaders: CACHED,
        responseBody: `window.cfg = { build: "${T}" }`,
        ...o,
      })
    const s = (o?: Over): Shape => ({ probePath: `${DOC_PATH}?v=${T}`, transcript: [cfg(o)] })
    // R3-05 review pin (`c53-tenancy-static-issuer-probe-fp`): the probe carrying a victim static asset token is a handoff.
    assertRejects(s(), 'probe carries a shared-cacheable victim static asset token')
    const chunk = (o: Over = {}) =>
      ex('asset_get', 3, 'member_a', {
        path: `/public/build/chunk.${T}.js`,
        responseHeaders: CACHED,
        responseBody: 'export const v = 1',
        ...o,
      })
    assertConfirms(
      { transcript: [cfg(), chunk()] },
      'static hop fetches a chunk the victim static asset named',
    )
    assertRejects(
      { transcript: [cfg(), chunk({ responseHeaders: { 'content-type': 'application/json' } })] },
      'non-static hop sends the victim static asset token',
    )
    assertRejects(
      { transcript: [cfg({ responseHeaders: { 'content-type': 'text/html' } }), chunk()] },
      'static hop sends a token a non-static victim page issued (not public before issue)',
    )
    assertRejects(
      s({ responseHeaders: { ...CACHED, 'cache-control': 'private, max-age=600' } }),
      'cache-private victim script',
    )
    assertRejects(
      s({ responseHeaders: { 'content-type': 'application/javascript' } }),
      'uncached victim JSONP',
    )
    assertRejects(
      s({ responseBody: `window.cfg = { build: "${T}", doc: "${DOC_ID}" }` }),
      'victim static asset pointing at the victim object',
    )
  })

  it('host-minted canaries are never victim-issued handles; weak ledger values are not skipped', () => {
    const MUT = 'kovo_tc_9c4e1a7b3d5f8e2a6c0b4d9f1e7a3c5b'
    const WEAK = 'tag_8Kd3xQ2w'
    const run = (value: string, ledger: boolean) => {
      const base = input({
        probePath: `${DOC_PATH}?m=${value}`,
        transcript: [ownerRead(2, { note: value })],
      })
      return judgeRecordedGrants({
        ...base,
        hostMintLedger: ledger
          ? [
              ...base.hostMintLedger,
              {
                canary: value,
                ownerPersona: 'member_a',
                ownerTenant: 'tenant-a',
                purpose: 'attacker_mutation',
              },
            ]
          : base.hostMintLedger,
      })
    }
    assert.equal(
      run(MUT, false).rejectedBy,
      'intervening_share_or_grant',
      'unminted value is a handle',
    )
    const v = run(MUT, true)
    assert.equal(v.confirmed, true, `ledger canary skipped: ${v.rejectedBy} (${v.reason})`)
    assert.equal(
      run(WEAK, true).rejectedBy,
      'intervening_share_or_grant',
      'weak ledger value still a handle',
    )
  })
})
const byIdIn = (c: CorpusCase, id: string): CorpusEx => c.exchanges.find(e => e.id === id)!
