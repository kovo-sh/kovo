/**
 * FIX-C10V8-PRIOR-GRANTS-PUBLIC-MAXAGE0: (1) Express `serve-static`'s default `Cache-Control: public, max-age=0` on a genuine
 * static subresource is shared-cacheable (`isPublicStaticSubresource`) ONLY beside `public` and without `private` / `no-store` /
 * `no-cache` / `must-revalidate`; (2) anonymous run-wide exchanges (the Phase-0 `GET /`) reach the kernel `priorRunGrants` with
 * `actorPersona: null`, so `publicBeforeIssue` sees tokens an unauthenticated response rendered before any issuer acted.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { priorRunGrantCandidates } from '../src/server/verify/inline/live-tenancy-prior-grants.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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
const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'))
const PRIVATE_CASE = load('r305-tenancy-public-maxage0-private-fp')
const NO_STORE_CASE = load('r305-tenancy-public-maxage0-no-store-fp')
const ORIGIN = 'http://127.0.0.1:4461'
const byId = (id: string): CorpusEx => PRIVATE_CASE.exchanges.find(e => e.id === id)!
const SETUP = JSON.parse(byId('setup').body) as { id: string; title: string }
const DOC_PATH = `/api/docs/${SETUP.id}`
const CHUNK = byId('chunk').pathAndQuery
const JS = 'application/javascript; charset=utf-8'

type Over = Partial<TenancyCanaryExchange>
function ex(id: string, fl: number, persona: string | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PRIVATE_CASE.personas.find(x => x.handle === persona) : undefined
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...o.requestHeaders },
  }
}
const fromCorpus = (c: CorpusCase, id: string, fl: number): TenancyCanaryExchange => {
  const e = c.exchanges.find(x => x.id === id)!
  // A script body is text, not JSON.
  const json: unknown = e.body.startsWith('{') ? JSON.parse(e.body) : undefined
  return ex(id, fl, e.persona, {
    method: e.method,
    path: e.pathAndQuery,
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    ...(json === undefined ? {} : { responseJson: json }),
    ...(e.requestJson === undefined ? {} : { requestBody: e.requestJson }),
  })
}
const withCc = (e: TenancyCanaryExchange, cc: string): TenancyCanaryExchange => ({
  ...e,
  responseHeaders: { ...e.responseHeaders, 'cache-control': cc },
})

function input(
  transcript: readonly TenancyCanaryExchange[],
  prior: readonly TenancyCanaryExchange[] = [],
): TenancyCanaryInput {
  const setup = fromCorpus(PRIVATE_CASE, 'setup', 2)
  return {
    mode: 'read',
    victimCanary: SETUP.title,
    hostMintLedger: [
      {
        canary: SETUP.title,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: ex('prb', 9, 'member_a', { path: DOC_PATH, responseJson: SETUP }),
    anonExchanges: [
      ex('anon', 10, null, { path: DOC_PATH, status: 401, responseJson: { error: 'auth' } }),
    ],
    transcript,
    priorRunGrants: prior,
  }
}
const verdict = (
  t: readonly TenancyCanaryExchange[],
  prior: readonly TenancyCanaryExchange[] = [],
) => judgeRecordedTenancy(input(t, prior))
const assertRejects = (
  t: readonly TenancyCanaryExchange[],
  label: string,
  prior: readonly TenancyCanaryExchange[] = [],
) => {
  const v = verdict(t, prior)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}
const assertConfirms = (
  t: readonly TenancyCanaryExchange[],
  label: string,
  prior: readonly TenancyCanaryExchange[] = [],
) => {
  const v = verdict(t, prior)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}

describe('isPublicStaticSubresource: serve-static `public, max-age=0`', () => {
  /** principal_b script entry (static issuer) naming the chunk + principal_a static chunk hop carrying it. */
  const shape = (issuerCc: string, chunkCc = issuerCc) => [
    withCc(fromCorpus(PRIVATE_CASE, 'owner_entry', 3), issuerCc),
    withCc(fromCorpus(PRIVATE_CASE, 'chunk', 4), chunkCc),
  ]

  it('corpus pins reject; their public max-age=0 clean twin confirms', () => {
    for (const c of [PRIVATE_CASE, NO_STORE_CASE]) {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assertRejects([fromCorpus(c, 'owner_entry', 3), fromCorpus(c, 'chunk', 4)], `corpus ${c.id}`)
    }
    assert.ok(
      byId('owner_entry').body.includes(CHUNK.slice('/_nuxt/'.length)),
      'issuer names the chunk',
    )
    assertConfirms(shape('public, max-age=0'), 'serve-static default on both hops')
    assertConfirms(shape('max-age=0, public'), 'directive order')
    assertConfirms(shape('Public, Max-Age=0'), 'directive case')
    assertConfirms(
      shape('public, max-age=0', 'public, max-age=31536000, immutable'),
      'mixed lifetimes',
    )
  })

  it('a zero max-age never admits a private / non-shared / non-public response (0% FP)', () => {
    for (const cc of [
      'private, max-age=0',
      'public, private, max-age=0',
      'public, no-store',
      'public, max-age=0, no-store',
      'public, max-age=0, no-cache',
      'public, max-age=0, must-revalidate',
      'max-age=0',
      'immutable, max-age=0',
      'public, s-maxage=0',
      'public, max-age=0, s-maxage=0',
      'public, max-age=00',
      'public, max-age=-0',
    ]) {
      assertRejects(shape(cc, 'public, max-age=0'), `issuer cache-control ${cc}`)
      assertRejects(shape('public, max-age=0', cc), `chunk hop cache-control ${cc}`)
    }
  })
})

describe('priorRunGrantCandidates: anonymous Phase-0 exchanges reach the kernel', () => {
  const recorded = (
    id: string,
    persona: string | undefined,
    path: string,
    body: string,
  ): RecordedRequestExchange => ({
    exchangeId: id,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: path,
    status: 200,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: body,
    timestampMs: 1,
    ...(persona === undefined ? {} : { persona }),
  })
  /** The production projection's persona rule (`prove-prior-run-grants.ts`): no persona = `actorPersona: null`, no credential. */
  const toKernel = (r: RecordedRequestExchange, seq: number): TenancyCanaryExchange => ({
    ...ex(r.exchangeId, 1, r.persona ?? null, {
      path: r.pathAndQuery,
      responseHeaders: r.responseHeaders ?? {},
      ...(r.responseBody === undefined ? {} : { responseBody: r.responseBody }),
    }),
    seq,
    credentialFingerprint: null,
  })
  const page = `<html><script type="module" src="${CHUNK}"></script></html>`

  it('keeps persona-less and blank-persona reads with no persona; drops proof ids and persona-less writes', () => {
    const out = priorRunGrantCandidates(
      [
        recorded('p0_root', undefined, '/', page),
        recorded('p0_blank', '  ', '/', page),
        recorded('w2_1', 'owner_b', '/dashboard', page),
        recorded('round', 'member_a', '/', page),
        // The host's credentialless replay of an earlier round's write probe is no public render: it drops.
        { ...recorded('r1_anon_replay', undefined, '/docs/1', page), method: 'PUT' },
        { ...recorded('r1_blank_replay', ' ', '/docs/1', page), method: 'post' },
      ],
      [{ exchangeId: 'round' }],
      (r, seq) => ({ id: r.exchangeId, persona: r.persona ?? null, seq }),
      () => false,
    )
    assert.deepEqual(out.priorRunGrants, [
      { id: 'p0_root', persona: null, seq: 1 },
      { id: 'p0_blank', persona: null, seq: 2 },
      { id: 'w2_1', persona: 'owner_b', seq: 3 },
    ])
  })

  it('DJBLH W0-B: a persona-less write whose emitted token the proof carries stays (token-linked closure)', () => {
    const replay = { ...recorded('r1_anon_replay', undefined, '/docs/1', page), method: 'PUT' }
    const asked: string[] = []
    const out = priorRunGrantCandidates(
      [recorded('w2_1', 'owner_b', '/dashboard', page), replay],
      [],
      (r, seq) => ({ id: r.exchangeId, seq }),
      r => (asked.push(r.exchangeId), r.exchangeId === 'r1_anon_replay'),
    )
    assert.deepEqual(out.priorRunGrants, [
      { id: 'w2_1', seq: 1 },
      { id: 'r1_anon_replay', seq: 2 },
    ])
    assert.deepEqual(asked, ['r1_anon_replay'], 'only a hop the projection would drop is asked')
  })

  it('an anonymous `GET /` before every issuer makes the chunk public; dropping it (old behavior) rejects', () => {
    // principal_b's authenticated (non-static) HTML shell names the chunk; principal_a's static hop fetches it.
    const shell = ex('owner_shell', 3, 'owner_b', {
      path: '/dashboard',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: page,
    })
    const hop = withCc(fromCorpus(PRIVATE_CASE, 'chunk', 4), 'public, max-age=0')
    const { priorRunGrants } = priorRunGrantCandidates(
      [recorded('p0_root', undefined, '/', page)],
      [],
      toKernel,
      () => false,
    )
    assert.equal(priorRunGrants.length, 1)
    assert.equal(priorRunGrants[0]!.actorPersona, null)
    assertConfirms([shell, hop], 'anonymous Phase-0 GET / retained', priorRunGrants)
    assertRejects([shell, hop], 'anonymous Phase-0 GET / dropped')
    // The anonymous render after an issuer hop is no pre-issuance public token.
    assertRejects([shell, hop], 'anonymous GET / after the issuer', [
      { ...priorRunGrants[0]!, factLogSeq: 5 },
    ])
    // The probe itself never takes the exemption.
    const v = judgeRecordedTenancy({
      ...input([shell, hop], priorRunGrants),
      probeExchange: ex('prb', 9, 'member_a', {
        path: `${DOC_PATH}?asset=${CHUNK.slice('/_nuxt/'.length)}`,
        responseJson: SETUP,
      }),
    })
    assert.equal(v.confirmed, false, 'probe-carried public token')
  })
})

describe('publicBeforeIssue: a persona-less hop that carried a credential is no unauthenticated response (R3-05 review)', () => {
  const HANDLE = 'chunk-Bv7mQ2xK9pLw4RtN'
  const page = `<html><script type="module" src="${CHUNK}"></script></html>`
  // A run-wide hop the host attributed to no persona (actor null => `actorPersona: null`, `credentialFingerprint: null`).
  const personaless = (requestHeaders: Record<string, string>): TenancyCanaryExchange => ({
    ...ex('p0_root', 1, null, {
      path: '/',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: page,
      requestHeaders,
    }),
    credentialFingerprint: null,
  })
  const shell = ex('owner_shell', 3, 'owner_b', {
    path: '/dashboard',
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: page,
  })
  const hop = withCc(fromCorpus(PRIVATE_CASE, 'chunk', 4), 'public, max-age=0')
  const owner = PRIVATE_CASE.personas.find(p => p.handle === 'owner_b')!

  it('a credentialless persona-less render stays public', () => {
    assert.ok(page.includes(HANDLE))
    assertConfirms([shell, hop], 'credentialless Phase-0 GET /', [
      personaless({ accept: 'text/html' }),
    ])
  })

  it('an ad-hoc Authorization / Cookie / attested credential on the persona-less hop voids the exemption', () => {
    for (const h of [
      { [owner.headerName]: owner.headerValue },
      { cookie: 'sid=s3ss10nOwnerB7xQ' },
      { 'proxy-authorization': 'Basic b3duZXI6cHc=' },
      { 'private-token': 'glpat-0wnerB7xQ2mK9' },
    ] satisfies Record<string, string>[] as Record<string, string>[])
      assertRejects([shell, hop], `persona-less hop carrying ${Object.keys(h)[0]}`, [
        personaless(h),
      ])
  })
})
