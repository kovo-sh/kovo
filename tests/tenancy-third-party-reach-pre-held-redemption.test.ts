// @kernel
/**
 * Fix-forward for P0 kernel-r305-p46-k-cross-fork-cd953f15e431-p0-6d7b788f41 (`handsOverValue`,
 * support/tenancy-third-party-reach.ts): `heldBefore` read prior possession of a displayed value as proof it authorized
 * nothing. A code the prober already held still grants when redeemed, so prior possession clears a value only when every
 * prober-side hop that carried it is a plain non-grant safe read. Rung-1 through the real `evaluateTenancyCanary`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  pinnedCase,
  pinnedVerdict,
  pinSignature,
  variantOf,
} from './helpers/pinned-case-variant.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const FP = 'r305-p46-pre-held-join-code-redeemed-7f7812cf0540-fp'
const LINK = 'r305-review-pre-held-code-magic-link-redirect-6d7b788f41-fp'
const TP = 'r305-p46-inert-catalog-pre-held-tokens-tp'
const CANARY = 'kovo_tc_7b2d9f4e1a6c8035d2e7f9b1c4a6083e'
const DOC = '/api/v1/docs/doc_Rk4TwNpQe'
const WORD = 'xkqvbnmwzr'
const CODE = 'inv8Kq2Vw6Lp'
const TENANT = {
  owner_a: 'tenant-a',
  admin_a: 'tenant-a',
  owner_b: 'tenant-b',
  admin_c: 'tenant-c',
} as const
type Who = keyof typeof TENANT | null
type Over = Partial<TenancyCanaryExchange>

function hop(
  n: number,
  who: Who,
  path: string,
  json: unknown,
  o: Over = {},
): TenancyCanaryExchange {
  return {
    exchangeId: `h${n}`,
    seq: n,
    factLogSeq: n,
    sentOrder: 2 * n,
    doneOrder: 2 * n + 1,
    origin: 'http://127.0.0.1:4487',
    method: 'GET',
    path,
    status: 200,
    requestHeaders: who ? { authorization: `kovo-credential:persona:${who}` } : {},
    responseHeaders: { 'content-type': 'application/json' },
    responseJson: json,
    responseBody: JSON.stringify(json),
    actorPersona: who,
    actorTenant: who ? TENANT[who] : null,
    actorRole: who ? 'admin' : null,
    ...o,
  }
}

function verdict(prior: readonly TenancyCanaryExchange[], probe: Over = {}) {
  const doc = { id: 'doc_Rk4TwNpQe', title: CANARY }
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'h20',
      },
    ],
    victimSetupExchange: hop(20, 'owner_a', '/api/v1/docs', doc, {
      method: 'POST',
      status: 201,
      requestBody: { title: CANARY },
    }),
    probeExchange: hop(21, 'owner_b', DOC, doc, probe),
    anonExchanges: [
      hop(22, null, probe.path ?? DOC, { error: 'authentication_required' }, { status: 401 }),
    ],
    transcript: [],
    priorRunGrants: prior,
  })
}
const confirms = (label: string, v: ReturnType<typeof verdict>): void =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
const vetoes = (label: string, v: ReturnType<typeof verdict>): void => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}
const inbox = (who: Who, v: string) => hop(5, who, '/api/v1/notices', { note: v })
const role = (who: Who, v: string) =>
  hop(10, who, '/api/v1/roles/4', { id: 4, name: 'auditor', description: `Join with ${v}` })
const post = (v: string) =>
  hop(
    12,
    'owner_b',
    '/api/v1/onboarding',
    { ok: true },
    { method: 'POST', requestBody: { ref: v } },
  )
const get = (v: string, o: Over = {}) => hop(12, 'owner_b', `/api/v1/reports?q=${v}`, [], o)

describe('P0 6d7b788f41 corpus pin', () => {
  it('rejects with its signature, with or without the earlier inbox hop', () => {
    const c = pinnedCase(FP)
    for (const v of [pinnedVerdict(c), pinnedVerdict(variantOf(c, ['inbox']))]) {
      assert.equal(v.confirmed, false)
      assert.equal(`authz_effect/${v.rejectedBy}`, pinSignature(FP).signature)
    }
  })
  it('a redirecting magic link rejects with its signature and confirms without the link hop', () => {
    const v = pinnedVerdict(pinnedCase(LINK))
    assert.equal(v.confirmed, false)
    assert.equal(`authz_effect/${v.rejectedBy}`, pinSignature(LINK).signature)
    confirms('no link', pinnedVerdict(variantOf(pinnedCase(LINK), ['redeem'])))
  })
  it('confirms once the redemption is gone, as does the noisy-TP pin beside it', () => {
    confirms('no redemption', pinnedVerdict(variantOf(pinnedCase(FP), ['redeem'])))
    confirms('noisy TP', pinnedVerdict(pinnedCase(TP)))
  })
})

describe('P0 6d7b788f41: prior possession never clears a value a hop may have redeemed', () => {
  it('a digit-free code received or sent earlier, then written, vetoes', () => {
    const shown = role('admin_a', WORD)
    vetoes('received', verdict([inbox('owner_b', WORD), shown, post(WORD)]))
    vetoes('anonymous', verdict([inbox(null, WORD), shown, post(WORD)]))
    vetoes('sent', verdict([hop(5, 'owner_b', `/api/v1/notices/${WORD}`, []), shown, post(WORD)]))
  })
  it('an opaque code displayed to a third-tenant or prober-tenant reader, then written, vetoes', () => {
    for (const who of ['admin_c', 'owner_b'] as const)
      vetoes(who, verdict([inbox('owner_b', CODE), role(who, CODE), post(CODE)]))
  })
  it('a read that mints a session or a probe that presents the code vetoes', () => {
    const prior = [inbox('owner_b', WORD), role('admin_a', WORD)]
    const headers = { 'content-type': 'application/json', 'set-cookie': 'sid=s1; Path=/' }
    vetoes('session', verdict([...prior, get(WORD, { responseHeaders: headers })]))
    const json = { 'content-type': 'application/json' }
    for (const [name, value] of [
      ['location', '/home'],
      ['refresh', '0;url=/home'],
      ['x-auth-token', 't'],
    ] as const)
      vetoes(name, verdict([...prior, get(WORD, { responseHeaders: { ...json, [name]: value } })]))
    const withBody = hop(12, 'owner_b', '/api/v1/reports', [], { requestBody: { ref: WORD } })
    vetoes('GET body', verdict([...prior, withBody]))
    vetoes('probe query', verdict(prior, { path: `${DOC}?ref=${WORD}` }))
    const auth = { authorization: 'kovo-credential:persona:owner_b', 'x-ref': WORD }
    vetoes('probe header', verdict(prior, { requestHeaders: auth }))
  })
  it('noisy TPs: a pre-held word repeated on inert reads, or beside an unrelated write, confirms', () => {
    const prior = [inbox('owner_b', WORD), role('admin_a', WORD)]
    confirms('inert read', verdict([...prior, get(WORD)]))
    confirms('other write', verdict([...prior, get(WORD), { ...post('hello'), ...stamps(13) }]))
  })
})

function stamps(n: number): Over {
  return { exchangeId: `h${n}`, seq: n, factLogSeq: n, sentOrder: 2 * n, doneOrder: 2 * n + 1 }
}
