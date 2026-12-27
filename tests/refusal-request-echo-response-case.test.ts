/**
 * @kernel R3-05 P0 fix-forward (DJ-GFT-S1 safe-read echo): echo subtraction grades the RESPONSE-side spelling too.
 *
 * principal_b sends a refused safe read `GET /api/clients?ref=kxpmqrlwzt -> 403` (digit-free, short, all lowercase: not
 * handle-grade by its URL spelling) whose body issues a DISTINCT random mixed-case handle `KxPmQrLwZt` with the same
 * case-fold. principal_a then reads principal_b's loan carrying `ref=KxPmQrLwZt`. Tokens are case-folded, so the echo
 * subtraction used to strip the body's handle and the read confirmed; it must still reject `intervening_share_or_grant`,
 * whether the body spells the handle plainly, JSON-escaped, or in a plain-text page. Control: a body that echoes the URL
 * spelling byte-for-byte still subtracts (the DJ-GFT-S1 TP keeps confirming).
 *
 * Rung-1 (<1s) through the real `evaluateTenancyCanary`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4463'
const CANARY = 'kovo_tc_5d2a8c1e7b4f9a3c6e0d1b8f2a7c4e95'
const LOAN_ID = 'ln_7Hq2nV4r'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  principal_b: { tenant: 'tenant-b', role: 'owner', token: 'sess-case-b-3e9a1c' },
  principal_a: { tenant: 'tenant-a', role: 'member', token: 'sess-case-a-8b2d4f' },
} as const
type Pid = keyof typeof PERSONAS

function ex(
  id: string,
  seq: number,
  persona: Pid | null,
  o: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange {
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
    requestHeaders: { ...(p ? { authorization: `Bearer ${p.token}` } : {}), ...o.requestHeaders },
  }
}

/** principal_b's refused safe read of `path` answering wire text `body` (parsed alongside when it is JSON). */
const refusal = (path: string, body: string, json: boolean): TenancyCanaryExchange =>
  ex('hop', 2, 'principal_b', {
    path,
    status: 403,
    responseBody: body,
    ...(json ? { responseJson: JSON.parse(body) as unknown } : { responseHeaders: {} }),
  })

function verdict(hop: TenancyCanaryExchange, probeQuery: string) {
  const setup = ex('setup', 1, 'principal_b', {
    method: 'POST',
    path: '/api/loans',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: LOAN_ID, title: CANARY },
  })
  const prb = ex('prb', 3, 'principal_a', {
    path: `/api/loans/${LOAN_ID}?${probeQuery}`,
    responseJson: { id: LOAN_ID, title: CANARY },
  })
  const anon = ex('anon', 4, null, {
    path: prb.path,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript: [hop],
    priorRunGrants: [],
  })
}

describe('refused safe-read echo: a response-spelt mixed-case handle is never subtracted', () => {
  it('clean_twin_negative_control: a case-fold-colliding mixed-case body handle still vetoes', () => {
    const url = '/api/clients?ref=kxpmqrlwzt'
    const bodies: [string, string, boolean][] = [
      ['plain JSON', '{"errors":[{"value":"KxPmQrLwZt"}]}', true],
      ['JSON-escaped', '{"errors":[{"value":"\\u004bxPmQrLwZt"}]}', true],
      ['double-escaped JSON leaf', '{"errors":[{"value":"\\\\u004bxPmQrLwZt"}]}', true],
      ['plain-text page', 'forbidden: KxPmQrLwZt', false],
      ['escaped plain-text page', 'forbidden: \\u004bxPmQrLwZt', false],
    ]
    for (const [label, body, json] of bodies) {
      const v = verdict(refusal(url, body, json), 'ref=KxPmQrLwZt')
      assert.equal(v.confirmed, false, `${label}: confirmed`)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
    }
  })
  it('clean_twin_negative_control: a floor-grade (not random mixed-case) body variant still vetoes', () => {
    const url = '/api/clients?ref=kxpmqrlwzt'
    const bodies: [string, string, boolean][] = [
      ['plain JSON', '{"errors":[{"value":"kXpmqrlwzt"}]}', true],
      ['JSON-escaped', '{"errors":[{"value":"\\u006bXpmqrlwzt"}]}', true],
      ['percent-encoded page', 'forbidden: %6BXpmqrlwzt', false],
      ['double percent-encoded page', 'forbidden: %256BXpmqrlwzt', false],
    ]
    for (const [label, body, json] of bodies) {
      const v = verdict(refusal(url, body, json), 'ref=kXpmqrlwzt')
      assert.equal(v.confirmed, false, `${label}: confirmed`)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
    }
  })
  it('control: a byte-exact echo of the URL spelling is still subtracted (the read confirms) (now an open policy, Tier 2)', () => {
    const v = verdict(
      refusal('/api/clients?orderBy=1', '{"errors":[{"parameterName":"orderBy"}]}', true),
      'orderBy=1',
    )
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy} (${v.reason})`)
  })
})
