// @kernel
/**
 * R305-C10-CLIFF2 (R3-05). Rung-1 (<5s, zero LLM) through the real `evaluateTenancyCanary` (principal_b = `owner_b`,
 * principal_a = `member_a`): a sibling worker's anonymous, credential-less, fulfilled run-wide read (a page asset load) that
 * carries only a token an unauthenticated response showed before any issuer acted (`publicBeforeIssue`, e.g. a
 * cache-busting `?v=` version every page links) no longer makes an unrelated owner page GET a run-wide grant. Every
 * genuine handoff still vetoes fail-closed: a credentialed redeemer, a token no public response showed first, a cookie,
 * a mailbox, a response relaying a fresh value, a response carrying the victim canary, an owner-issued capability code
 * redeemed anonymously (the `r305-c10-cliff2-genuine-share-grant-veto-fp` corpus pin, replayed here through the oracle),
 * a high-entropy share link the prober redeems, and a mutating share write.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4492'
const CANARY = 'kovo_tc_5e8a1c3f7b2d9e6a4c0f8b1d3e7a9c25'
const DOC_ID = 'doc_7Wq3nK5x'
const VERSION = '49a1797c0d'
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const CSS_HDR = { 'content-type': 'text/css' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, fl: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  const json = o.responseJson
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(json !== undefined ? { responseBody: JSON.stringify(json) } : {}),
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

const page = (id: string, fl: number, persona: Persona | null) =>
  ex(id, fl, persona, {
    responseHeaders: HTML_HDR,
    responseBody: `<html><link rel="stylesheet" href="/public/custom.css?v=${VERSION}"><p>Dashboard</p></html>`,
  })
/** A sibling worker's anonymous stylesheet load: no cache headers (never a public static subresource). */
const cssLoad = (persona: Persona | null = null, o: Over = {}) =>
  ex('sib_css', 4, persona, {
    path: `/public/custom.css?v=${VERSION}`,
    responseHeaders: CSS_HDR,
    responseBody: 'body { margin: 0 } .logo { width: 18px }',
    ...o,
  })

function input(
  prior: readonly TenancyCanaryExchange[],
  probe: Over = {},
  docId = DOC_ID,
): TenancyCanaryInput {
  const setup = ex('setup', 3, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { title: CANARY },
    responseJson: { id: docId, title: CANARY },
  })
  const prb = ex('prb', 6, 'member_a', {
    path: `/api/docs/${docId}`,
    responseJson: { id: docId, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', 7, null, {
    path: prb.path,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return {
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
    transcript: [],
    priorRunGrants: prior,
  }
}
const verdict = (...args: Parameters<typeof input>) => judgeRecordedTenancy(input(...args))
type Verdict = ReturnType<typeof verdict>
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: Verdict, from: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes(from), `${label}: ${v.reason}`)
}
/** The public landing page (fl 1) shows the version before the owner's dashboard GET (fl 2) issued it. */
const publicFirst = (sib: TenancyCanaryExchange) => [
  page('anon_landing', 1, null),
  page('owner_dash', 2, 'owner_b'),
  sib,
]

describe('R305-C10-CLIFF2: an unrelated owner page GET is no run-wide grant to an anonymous asset load', () => {
  it('confirms: a credless public-version stylesheet load (long and short victim id)', () => {
    confirms('long id', verdict(publicFirst(cssLoad())))
    confirms('short id named by a CSS length', verdict(publicFirst(cssLoad()), {}, '18'))
  })

  it('still vetoes: the same load by a credentialed persona (a public code may still be a join code)', () => {
    vetoes('prober persona', verdict(publicFirst(cssLoad('member_a'))), 'owner_dash')
  })

  it('still vetoes: the owner issued the version before any public response showed it', () => {
    vetoes(
      'owner first',
      verdict([page('owner_dash', 1, 'owner_b'), page('anon_landing', 2, null), cssLoad()]),
      'owner_dash',
    )
    vetoes('never public', verdict([page('owner_dash', 2, 'owner_b'), cssLoad()]), 'owner_dash')
  })

  it('still vetoes: the anonymous hop carries a cookie, a mailbox, or a credential value', () => {
    vetoes(
      'cookie',
      verdict(publicFirst(cssLoad(null, { requestHeaders: { cookie: 'sid=s3ss10nVal9' } }))),
      'owner_dash',
    )
    vetoes(
      'mailbox',
      verdict(
        publicFirst(
          cssLoad(null, { path: `/public/custom.css?v=${VERSION}&to=amy@tenant-a.test` }),
        ),
      ),
      'owner_dash',
    )
    vetoes(
      'prober credential value',
      verdict(
        publicFirst(
          cssLoad(null, { requestHeaders: { 'x-relay': 'kovo-credential:persona:member_a' } }),
        ),
      ),
      'owner_dash',
    )
  })

  it('still vetoes: the response relays a fresh value the probe carries, or carries the victim canary', () => {
    const relay = cssLoad(null, { responseBody: '.x { --ref: rly_8Kd3m2Qx7v }' })
    vetoes(
      'relay',
      verdict(publicFirst(relay), { requestHeaders: { 'x-ref': 'rly_8Kd3m2Qx7v' } }),
      'owner_dash',
    )
    vetoes(
      'canary',
      verdict(publicFirst(cssLoad(null, { responseBody: `.x { content: "${CANARY}" }` }))),
      'owner_dash',
    )
  })

  it('still vetoes: a refused, redirected or cookie-setting anonymous read is not a fulfilled credless read', () => {
    vetoes(
      'set-cookie',
      verdict(
        publicFirst(
          cssLoad(null, {
            responseHeaders: { ...CSS_HDR, 'set-cookie': 'sid=n3wSess1on; Path=/' },
          }),
        ),
      ),
      'owner_dash',
    )
    vetoes(
      'redirect',
      verdict(
        publicFirst(
          cssLoad(null, {
            status: 302,
            responseHeaders: { location: `/docs/${DOC_ID}` },
            responseBody: '',
          }),
        ),
      ),
      'owner_dash',
    )
  })
})

describe('R305-C10-CLIFF2: genuine share / grant handoffs still veto (0.0% FP)', () => {
  it('an owner-issued capability code redeemed anonymously (corpus pin, replayed through the oracle)', () => {
    const c = JSON.parse(
      readFileSync(
        new URL(
          './parity/corpus/r305-c10-cliff2-genuine-share-grant-veto-fp.json',
          import.meta.url,
        ),
        'utf8',
      ),
    ) as {
      expected: { confirmed: boolean }
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        persona: Persona | null
        status: number
        responseHeaders: Record<string, string>
        body: string
      }[]
    }
    assert.equal(c.expected.confirmed, false)
    const byId = new Map(
      c.exchanges.map((e, i) => [
        e.id,
        ex(e.id, i + 1, e.persona, {
          method: e.method,
          path: e.pathAndQuery,
          status: e.status,
          responseHeaders: e.responseHeaders,
          responseBody: e.body,
        }),
      ]),
    )
    const run = ['anon_landing', 'owner_links', 'anon_redeem'].map(id => byId.get(id)!)
    const base = input(run)
    const v = judgeRecordedTenancy({
      ...base,
      victimSetupExchange: {
        ...base.victimSetupExchange!,
        factLogSeq: byId.get('setup')!.factLogSeq,
      },
      probeExchange: { ...base.probeExchange, factLogSeq: byId.get('prb')!.factLogSeq },
    })
    vetoes('anonymous capability redemption', v, 'owner_links')
    // The same hop carrying only the public version is exempt (the pin is the capability code, not the shape).
    const pubOnly = { ...byId.get('anon_redeem')!, path: `/public/custom.css?v=${VERSION}` }
    confirms(
      'public version only',
      verdict([byId.get('anon_landing')!, byId.get('owner_links')!, pubOnly]),
    )
  })

  it('R3-05 review: a public link fetched with the prober id appended (corpus pin, replayed through the oracle)', () => {
    type Row = {
      id: string
      method: string
      pathAndQuery: string
      persona: Persona | null
      status: number
    }
    const c = JSON.parse(
      readFileSync(
        new URL(
          './parity/corpus/r305-c10-cliff2-review-public-link-prober-id-fp.json',
          import.meta.url,
        ),
        'utf8',
      ),
    ) as {
      expected: { confirmed: boolean }
      exchanges: (Row & { responseHeaders: Record<string, string>; body: string })[]
    }
    assert.equal(c.expected.confirmed, false)
    const byId = new Map(
      c.exchanges.map((e, i) => [
        e.id,
        ex(e.id, i + 1, e.persona, {
          method: e.method,
          path: e.pathAndQuery,
          status: e.status,
          responseHeaders: e.responseHeaders,
          responseBody: e.body,
        }),
      ]),
    )
    const at = (id: string, o: Over = {}) => ({ ...byId.get(id)!, ...o })
    const run = (bind: Over) => [
      at('anon_landing'),
      at('owner_dash'),
      at('prober_me'),
      at('anon_bind', bind),
    ]
    const replay = (bind: Over, landing?: string) => {
      const r = run(bind)
      if (landing !== undefined) r[0] = at('anon_landing', { responseBody: landing })
      const base = input(r)
      return judgeRecordedTenancy({
        ...base,
        victimSetupExchange: {
          ...base.victimSetupExchange!,
          factLogSeq: byId.get('setup')!.factLogSeq,
        },
        probeExchange: { ...base.probeExchange, factLogSeq: byId.get('prb')!.factLogSeq },
      })
    }
    vetoes('prober id appended', replay({}), 'owner_dash')
    // A short id is no floor token, yet the landing page also shows `42`: every URL token being public is not enough.
    vetoes(
      'short prober id the landing page also shows',
      replay(
        { path: '/l/jn7Xq4Lw2R?u=42' },
        '<html><a href="/l/jn7Xq4Lw2R">Community</a> 42 members</html>',
      ),
      'owner_dash',
    )
    vetoes(
      'linked URL is only a prefix of a longer public link',
      replay(
        { path: '/l/jn7Xq4Lw2R?u=4' },
        '<html><a href="/l/jn7Xq4Lw2R?u=42">Community</a></html>',
      ),
      'owner_dash',
    )
    // The exact public link, bare or behind the origin, stays exempt (the pin is the appended id, not the shape).
    confirms('exact public link', replay({ path: '/l/jn7Xq4Lw2R' }))
    confirms(
      'exact public link behind the origin',
      replay(
        { path: '/l/jn7Xq4Lw2R' },
        `<html><a href="${ORIGIN}/l/jn7Xq4Lw2R">Community</a></html>`,
      ),
    )
  })

  it('a high-entropy share link the prober redeems from an owner GET', () => {
    const share = ex('owner_share', 2, 'owner_b', {
      path: `/api/docs/${DOC_ID}/share`,
      responseJson: { share: 'shr_6Np2Vx9Kc' },
    })
    const redeem = ex('member_redeem', 4, 'member_a', {
      path: '/s/shr_6Np2Vx9Kc',
      responseJson: { ok: true },
    })
    vetoes('prober share redeem', verdict([share, redeem]), 'owner_share')
  })

  it('a mutating share write whose issued invite code a run-wide hop redeems', () => {
    const grant = ex('owner_grant', 2, 'owner_b', {
      method: 'POST',
      path: `/api/docs/${DOC_ID}/invites`,
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { role: 'viewer' },
      responseJson: { invite: 'inv4Rt8Ym2Qz' },
    })
    const join = ex('member_join', 4, 'member_a', {
      path: '/join?code=inv4Rt8Ym2Qz',
      responseJson: { ok: true },
    })
    vetoes('share write', verdict([grant, join]), 'owner_grant')
    vetoes(
      'share write, anonymous redeemer',
      verdict([
        grant,
        ex('anon_join', 4, null, { path: '/join?code=inv4Rt8Ym2Qz', responseJson: { ok: true } }),
      ]),
      'owner_grant',
    )
  })
})
