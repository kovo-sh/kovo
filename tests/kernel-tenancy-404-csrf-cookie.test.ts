/**
 * Tenancy canary handle veto @kernel (FIX-C10V8-404-CSRFTOKEN-REDEMPTION, superseded by EP-W0 Move M2a): a denied /
 * not-found hop (in-round or run-wide `priorRunGrants`) setting NO cookie is no handle redemption. EP-W0 deleted the
 * anti-forgery cookie-name list (`csrftoken`, `XSRF-TOKEN`, `_csrf`, ...): cookie names never decide, so a refusal setting
 * ANY cookie stays a redemption (0 FP, recall traded for the wordlist). Also: a session / unknown / bare / prefixed cookie
 * on any status, a mixed folded header, a cookie on a 2xx / 3xx, and any unparseable fragment. Rung-1 (<5s, zero LLM)
 * through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4461'
const CANARY = 'kovo_tc_5d2a8f1c7e3b49a6d0c8e2f4b1a7d936'
const DOC_ID = 'doc_8Wn3Kq7v'
const DOC_PATH = `/api/docs/${DOC_ID}`
const INVITE = 'inv_Hz4Rm8Tq2YcL6pN'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', token: 'Bearer parity-404csrf-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', token: 'Bearer parity-404csrf-member-a' },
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
    requestHeaders: { ...(p ? { authorization: p.token } : {}), ...o.requestHeaders },
  }
}
const json = (v: unknown): Over => ({ responseJson: v, responseBody: JSON.stringify(v) })
const setup = ex('setup', 1, 'owner_b', {
  method: 'POST',
  path: '/api/docs',
  status: 201,
  requestBody: { title: CANARY },
  ...json({ id: DOC_ID, title: CANARY }),
})
// The owner read issues an invite code as a JSON leaf value (victim-issued handle).
const ownerRead = ex('owner_read', 2, 'owner_b', {
  path: DOC_PATH,
  ...json({ id: DOC_ID, title: CANARY, invite: { code: INVITE } }),
})
/** A prober-side hop that presents the victim-issued invite in its path and gets `status` + `set-cookie`. */
const hop = (seq: number, status: number, setCookie: string, o: Over = {}): TenancyCanaryExchange =>
  ex('hop', seq, 'member_a', {
    path: `/s/${INVITE}`,
    status,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8', 'set-cookie': setCookie },
    responseBody: '<html><body><h1>Not Found</h1></body></html>',
    ...o,
  })

function input(s: { round?: TenancyCanaryExchange[]; prior?: TenancyCanaryExchange[] }) {
  const transcript = [ownerRead, ...(s.round ?? [])]
  const probeSeq = 2 + transcript.length
  const probe = ex('prb', probeSeq, 'member_a', {
    path: DOC_PATH,
    ...json({ id: DOC_ID, title: CANARY }),
  })
  const anon = ex('anon', probeSeq + 1, null, {
    path: DOC_PATH,
    status: 401,
    ...json({ error: 'authentication_required' }),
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
    probeExchange: probe,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: s.prior ?? [],
  } satisfies TenancyCanaryInput
}
const verdict = (s: Parameters<typeof input>[0]): string => {
  const v = judgeRecordedTenancy(input(s))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const VETO = 'intervening_share_or_grant'
/** Both placements: the settling round and a run-wide prior exchange. */
const both = (h: TenancyCanaryExchange): string[] => [
  verdict({ round: [{ ...h, seq: 3 }] }),
  verdict({ prior: [{ ...h, seq: 90 }] }),
]
const EXPIRES = 'Expires=Wed, 21 Oct 2026 07:28:00 GMT'

describe('tenancy canary: a denied / 404 Set-Cookie is a handle redemption whatever its name', () => {
  it('no hop confirms; a hop setting no cookie at all is not a redeemer (baseline)', () => {
    assert.equal(verdict({}), 'effect_policy_open')
    const noCookie = hop(3, 404, 'x=1', { responseHeaders: { 'content-type': 'text/html' } })
    assert.deepEqual(both(noCookie), ['confirmed', 'confirmed'])
  })

  it('EP-W0: 404 / 403 / 401 setting only anti-forgery-named cookies vetoes (names never decide)', () => {
    for (const [status, cookie] of [
      [404, 'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/; SameSite=Lax'],
      [404, `csrftoken=Q2w8Er4Ty6Ui0Op1; ${EXPIRES}; Max-Age=31449600; Path=/`],
      [403, 'XSRF-TOKEN=eyJpdiI6Ik1; Path=/; SameSite=Lax'],
      [401, '_csrf=Zx9Cv7Bn5Mm3; Path=/; HttpOnly'],
      [404, 'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/, _xsrf=2|a1b2c3d4|e5f6|1700000000; Path=/'],
      [404, 'csrf_token=Ab12Cd34\ncsrf-token=Ef56Gh78'],
      [404, 'csrf_token=Ab12Cd34\r\ncsrftoken=Ef56Gh78'],
    ] as const)
      assert.deepEqual(both(hop(3, status, cookie)), [VETO, VETO], cookie)
  })

  it('a session / unknown / bare / prefixed cookie on a denied hop still vetoes (0 FP)', () => {
    for (const cookie of [
      'sessionid=s_7Hk2Pq9Lz4Wm; Path=/; HttpOnly',
      'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/, sessionid=s_7Hk2Pq9Lz4Wm; HttpOnly',
      `csrftoken=Q2w8Er4Ty6Ui0Op1; ${EXPIRES}, sid=s_7Hk2Pq9Lz4Wm`,
      'csrftoken=Q2w8Er4Ty6Ui0Op1\naccess_token=at_9Lm2Qw',
      'csrftoken=Q2w8Er4Ty6Ui0Op1\rsessionid=s_7Hk2Pq9Lz4Wm',
      'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/x,jwt=eyJhbGci',
      'csrftoken=Q2w8Er4Ty6Ui0Op1, =s_7Hk2Pq9Lz4Wm',
      'csrftoken=Q2w8; Expires=Wed, 21 Oct 2026, sid=s_7Hk2',
      'csrf=9f8e7d; Path=/',
      '__Host-csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/; Secure',
      'pref=compact; Path=/',
    ])
      assert.deepEqual(both(hop(3, 404, cookie)), [VETO, VETO], cookie)
  })

  it('a second Set-Cookie header key with a session cookie still rejects', () => {
    const h = hop(3, 404, 'csrftoken=Q2w8Er4Ty6Ui0Op1')
    const two = {
      ...h,
      responseHeaders: { ...h.responseHeaders, 'Set-Cookie ': 'sessionid=s_7Hk2Pq9Lz4Wm' },
    }
    // In-round, the duplicate header key fails transcript integrity first: rejected either way.
    assert.deepEqual(
      both(two).map(v => v !== 'confirmed'),
      [true, true],
    )
    assert.equal(verdict({ prior: [{ ...two, seq: 90 }] }), 'effect_policy_open')
  })

  it('an anti-forgery cookie on a 2xx / 3xx redemption still vetoes', () => {
    // The 200 echoes the redeemed invite (victim-issued data), so only the cookie arm can make it a redeemer.
    const ok = hop(3, 200, 'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/', {
      responseHeaders: { ...JSON_HDR, 'set-cookie': 'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/' },
      ...json({ invite: { code: INVITE }, state: 'pending' }),
    })
    assert.deepEqual(both(ok), [VETO, VETO])
    const redirect = hop(3, 302, 'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/', {
      responseHeaders: { location: DOC_PATH, 'set-cookie': 'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/' },
      responseBody: '',
    })
    assert.deepEqual(both(redirect), [VETO, VETO])
  })

  it('non-401/403/404 structured denials (500 / 400 / 0) and partial-data GraphQL 403 still veto (0 FP)', () => {
    const gql = (status: number, body: unknown): TenancyCanaryExchange =>
      ex('hop', 3, 'member_a', {
        method: 'POST',
        path: '/graphql',
        status,
        requestHeaders: JSON_HDR,
        requestBody: JSON.stringify({
          query: `mutation { applyCode(code: "${INVITE}") { ok } auditLog }`,
        }),
        responseHeaders: { ...JSON_HDR, 'set-cookie': 'csrftoken=Q2w8Er4Ty6Ui0Op1; Path=/' },
        ...json(body),
      })
    const partial = {
      data: { applyCode: { ok: true } },
      errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' }, path: ['auditLog'] }],
    }
    const deniedOnly = {
      data: null,
      errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
    }
    for (const h of [
      gql(500, partial),
      gql(500, deniedOnly),
      gql(400, partial),
      gql(403, partial),
      gql(0, deniedOnly),
    ])
      assert.deepEqual(both(h), [VETO, VETO], `status=${h.status}`)
  })
})
