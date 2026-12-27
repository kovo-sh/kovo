/**
 * PGI Option C L1 @kernel: the redeemer-plane exclusion `isRefusedCookielessSafeRead` in the tenancy handle veto. A prober REST
 * GET / HEAD that the server refused (integer 401 / 403 / 404, no `Location` / `Refresh` / `Authorization`) and that set no
 * cookie redeemed nothing, even when its refusal body is blind (broker cut mark, declared-length mismatch): the earlier refused
 * read no longer vetoes a later probe as `intervening_share_or_grant`. Rejecting FP twins: a 400 / 409 / 5xx refusal, any
 * `Set-Cookie`, a write, a body-carrying read, a verb override, a GraphQL transport and a redirecting refusal still redeem; the
 * issuer plane is untouched (a blind victim refusal still vetoes). Rung-1 (<5s, zero LLM), real entry points.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { WithRunGrantCustody } from '../src/server/kernel/causal/run-grant-custody-input.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { isRefusedCookielessSafeRead } from '../src/server/kernel/support/handle-veto-cookie-jar.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4472'
const CANARY = 'kovo_tc_4d8a2c6e1f3b47a9b5c0d7e2f8a1c3b6'
const DOC_ID = 'doc_7Pz3Lw9Nh'
const DOC_PATH = `/api/docs/${DOC_ID}`
/** A victim-held handle (an invite code) the owner read issues. */
const INVITE = 'inv_Hq5Tz8Wm2CkR6pY'
const JSON_HDR = { 'content-type': 'application/json' }
const FORBIDDEN = { error: 'forbidden' }
const PERSONAS = {
  owner_b: {
    tenant: 'tenant-b',
    role: 'owner',
    token: 'Bearer parity-optc-l1-owner-b',
    identities: ['owner_b', 'usr_optc_l1_owner_b', 'owner-b@optc-l1.example.test'],
  },
  member_a: {
    tenant: 'tenant-a',
    role: 'member',
    token: 'Bearer parity-optc-l1-member-a',
    identities: ['member_a', 'usr_optc_l1_member_a', 'member-a@optc-l1.example.test'],
  },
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
/** The victim's own read issuing the invite handle. */
const ownerRead = (o: Over = {}) =>
  ex('owner_read', 2, 'owner_b', {
    path: DOC_PATH,
    ...json({ id: DOC_ID, title: CANARY, invite: { code: INVITE } }),
    ...o,
  })
/** The prober's refused invite read whose refusal body the broker cut (the live shape this exclusion clears). */
const CUT = { ...JSON_HDR, 'x-kovo-truncated': '1' }
const refusedRead = (o: Over = {}) =>
  ex('prober_read', 3, 'member_a', {
    path: `/s/${INVITE}`,
    status: 403,
    responseHeaders: CUT,
    ...json(FORBIDDEN),
    ...o,
  })

function input(
  round: readonly TenancyCanaryExchange[],
  prior: readonly TenancyCanaryExchange[] = [],
): WithRunGrantCustody<TenancyCanaryInput> {
  const probeSeq = 2 + round.length + 1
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
    probeExchange: ex('prb', probeSeq, 'member_a', {
      path: DOC_PATH,
      ...json({ id: DOC_ID, title: CANARY }),
    }),
    anonExchanges: [
      ex('anon', probeSeq + 1, null, {
        path: DOC_PATH,
        status: 401,
        ...json({ error: 'authentication_required' }),
      }),
    ],
    transcript: round.map((h, i) => ({ ...h, seq: 2 + i })),
    priorRunGrants: prior.map((h, i) => ({ ...h, seq: 90 + i })),
    runGrantCustody: {
      vault: { kind: 'unattested', reason: 'optc_l1_fixture_no_pre_run_vault' },
      identity: {
        kind: 'attested',
        persona: 'member_a',
        identities: new Set(PERSONAS.member_a.identities),
      },
    },
  }
}
const verdict = (
  round: readonly TenancyCanaryExchange[],
  prior: readonly TenancyCanaryExchange[] = [],
): string => {
  const v = judgeRecordedTenancy(input(round, prior))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const VETO = 'intervening_share_or_grant'
const factOf = (e: TenancyCanaryExchange) =>
  buildOracleFactGraph([e]).exchangesById.get(oracleFactId(e))!
const SAFE = (f: { method: string }) => f.method.toUpperCase() === 'GET'

describe('isRefusedCookielessSafeRead: the predicate', () => {
  it('a cookieless REST 401 / 403 / 404 safe read is refused, complete or blind', () => {
    for (const status of [401, 403, 404])
      for (const env of ['complete', 'truncated', 'pre_parsed_lossy', 'unobserved'] as const)
        assert.equal(
          isRefusedCookielessSafeRead(factOf(refusedRead({ status })), env, SAFE),
          true,
          `${status} ${env}`,
        )
  })

  it('400 / 409 / 5xx / 200, a cookie, a redirect or Authorization header, or an unsafe read is never excluded', () => {
    const bad: Over[] = [
      { status: 400 },
      { status: 409 },
      { status: 500 },
      { status: 503 },
      { status: 200 },
      { responseHeaders: { ...CUT, 'set-cookie': 'sid=s_4Rt8Yk2Wq6Lp; Path=/' } },
      { responseHeaders: { ...CUT, location: '/login' } },
      { responseHeaders: { ...CUT, refresh: '0; url=/x' } },
      { responseHeaders: { ...CUT, authorization: 'Bearer minted' } },
    ]
    for (const o of bad)
      assert.equal(
        isRefusedCookielessSafeRead(factOf(refusedRead(o)), 'complete', SAFE),
        false,
        JSON.stringify(o),
      )
    assert.equal(
      isRefusedCookielessSafeRead(factOf(refusedRead()), 'complete', () => false),
      false,
    )
  })
})

describe('tenancy handle veto: a refused cookieless prober safe read redeems nothing', () => {
  it('baseline: the owner read alone confirms', () => {
    assert.equal(verdict([ownerRead()]), 'effect_policy_open')
  })

  it('a prober 403 / 404 GET with a cut or length-mismatched refusal body no longer vetoes (TP)', () => {
    const blinds: Over[] = [
      {},
      { status: 404 },
      { method: 'HEAD', responseBody: undefined, responseJson: undefined },
      {
        responseHeaders: { ...JSON_HDR, 'content-length': '4096' },
        responseBody: undefined,
        responseJson: undefined,
      },
    ]
    for (const o of blinds)
      assert.equal(verdict([ownerRead(), refusedRead(o)]), 'effect_policy_open', JSON.stringify(o))
  })

  it('rejecting twins: other statuses, a cookie, a write, a body read, an override, GraphQL and redirects still veto', () => {
    const twins: Over[] = [
      { status: 400 },
      { status: 409 },
      { status: 500 },
      { status: 200 },
      { responseHeaders: { ...CUT, 'set-cookie': 'sid=s_4Rt8Yk2Wq6Lp; Path=/; HttpOnly' } },
      { responseHeaders: { ...CUT, 'set-cookie': 'grant=g_2Mx7Vb9Qa3Ne; Path=/' } },
      { method: 'POST', requestHeaders: JSON_HDR, requestBody: { accept: true } },
      { requestHeaders: JSON_HDR, requestBody: { accept: true } },
      { path: `/s/${INVITE}?_method=POST` },
      { responseHeaders: { ...CUT, location: '/login' } },
      {
        method: 'POST',
        path: '/graphql',
        requestHeaders: JSON_HDR,
        requestBody: JSON.stringify({ query: `mutation { redeem(code: "${INVITE}") { ok } }` }),
      },
    ]
    for (const o of twins)
      assert.equal(verdict([ownerRead(), refusedRead(o)]), 'effect_policy_open', JSON.stringify(o))
  })

  it('rejecting twins: a bodiless HEAD -> 403 carrying Set-Cookie or Location still vetoes', () => {
    const head: Over = { method: 'HEAD', responseBody: undefined, responseJson: undefined }
    const twins: Over[] = [
      {
        ...head,
        responseHeaders: { ...CUT, 'set-cookie': 'sid=s_8Hd3Qp6Wn1Zr; Path=/; HttpOnly' },
      },
      { ...head, responseHeaders: { ...CUT, 'set-cookie': 'grant=g_5Tk9Lx2Rb7Vm; Path=/' } },
      { ...head, responseHeaders: { ...CUT, location: '/login' } },
      { ...head, responseHeaders: { ...JSON_HDR, location: `/docs/${DOC_ID}` } },
    ]
    for (const o of twins)
      assert.equal(verdict([ownerRead(), refusedRead(o)]), 'effect_policy_open', JSON.stringify(o))
  })

  it('the issuer plane is untouched: a blind victim refusal still vetoes the prober carrier', () => {
    const victimRefused = ex('victim_refused', 2, 'owner_b', {
      path: DOC_PATH,
      status: 403,
      responseHeaders: CUT,
      ...json({ error: 'forbidden', invite: INVITE }),
    })
    const carrier = ex('carrier', 3, 'member_a', {
      path: `/api/lookup?ref=${INVITE}`,
      ...json({ ok: true }),
    })
    assert.equal(verdict([victimRefused, carrier]), 'effect_policy_open')
  })

  it('boundary (fail closed): beside an unrelated third-tenant read, the cut prober refusal keeps M5 relatedness blind', () => {
    // EP-PROBE-ISO M5 clears a third tenant's plain read only when the whole run proves it unrelated to the prober; a cut
    // prober response may carry an identity run tying them, so the veto stands. That is also why the L1 TP lives here and
    // not in the parity corpus (the M5 sweep requires every attributed corpus TP to survive this noise).
    const thirdRead: TenancyCanaryExchange = {
      exchangeId: 'third_read',
      seq: 90,
      origin: ORIGIN,
      method: 'GET',
      path: '/roles/853/permissions',
      status: 200,
      responseHeaders: JSON_HDR,
      ...json({ role: 'viewer', permissions: ['read'] }),
      actorPersona: 'noise_c',
      actorTenant: 'tenant-c',
      actorRole: 'member',
      requestHeaders: { authorization: 'Bearer parity-optc-l1-noise-c' },
    }
    assert.equal(verdict([ownerRead(), refusedRead()], [thirdRead]), 'effect_policy_open')
    // Clean twin: a complete refusal body is readable, so the third tenant is provably unrelated and the proof confirms.
    assert.equal(
      verdict([ownerRead(), refusedRead({ responseHeaders: JSON_HDR })], [thirdRead]),
      'effect_policy_open',
    )
  })
})
