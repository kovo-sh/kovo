/**
 * Post-merge R3-05 P0 `kernel-r305-qa-p1-c60-42b6b6-7d84161e1fae-p0-bb3affb480` (fix-forward of QA c60-42b6b6753b): widening the
 * `victimIssuedHandle` issuer plane to scan server-made file-media bodies must stay monotone toward veto. Before the fix the widened
 * plane also fed the redeemer exemption (`isIssued`: a 2xx hop volunteering "victim-issued data" is an exploratory leak, not a
 * grant), so a principal_b server-made PDF sharing one token with principal_a's redeem response exempted the hop that redeemed a
 * JSON-issued principal_b invite code, and the probe read confirmed. Exemptions now read the pre-widening plane (every file-media body
 * skipped); only the veto side reads the widened one. Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4472'
const CANARY = 'kovo_tc_9c2e7a4b1d8f3e6a0b5c2d9f4e1a7b38'
const DOC_ID = 'doc_5Rw2kP9x'
const JSON_HDR = { 'content-type': 'application/json' }
const INVITE = 'inv7Kp2Lm9Qx'
const REF = 'Rq8mT3vX6wZd'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer qa-mono-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer qa-mono-member-a' },
} as const
type Over = Partial<TenancyCanaryExchange>

function ex(
  id: string,
  seq: number,
  persona: keyof typeof PERSONAS | null,
  o: Over,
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
    requestHeaders: { ...(p ? { authorization: p.auth } : {}), ...o.requestHeaders },
  }
}
/** principal_b mints an invite code in a JSON response (the issued handle). */
const invite = (seq: number) =>
  ex('owner_invite', seq, 'owner_b', {
    path: '/api/workspace',
    responseJson: { name: 'ws', joinCode: INVITE },
  })
/** principal_b downloads a server-generated report (`ct`) whose body carries `REF` (never a re-download of an upload). */
const report = (seq: number, ct: string) =>
  ex('owner_report', seq, 'owner_b', {
    path: '/api/reports/7/export',
    responseHeaders: { 'content-type': ct },
    responseBody: `1 0 obj << /Type /Catalog >> endobj\n% ref ${REF}\ntrailer << /Size 2 >>\n`,
  })
/** principal_a redeems the invite code (200) and its response volunteers `REF` inside a composite string leaf. */
const redeem = (seq: number) =>
  ex('member_redeem', seq, 'member_a', {
    method: 'POST',
    path: '/api/session/links',
    requestHeaders: JSON_HDR,
    requestBody: { code: INVITE },
    responseJson: { ok: true, note: `joined via ref ${REF} today` },
  })

function input(transcript: readonly TenancyCanaryExchange[]) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const seq = 2 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: `/api/docs/${DOC_ID}`,
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const anon = ex('anon', seq + 1, null, {
    path: prb.path,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return {
    mode: 'read' as const,
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed' as const,
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript: [setup, ...transcript],
    priorRunGrants: [],
  }
}
const verdict = (transcript: readonly TenancyCanaryExchange[]) =>
  judgeRecordedTenancy(input(transcript))

describe('P0 fix-forward: file-media issuer widening never exempts a redeemer hop', () => {
  it('a server-made file body sharing a token with the redeem response still vetoes the redeemed invite', () => {
    for (const ct of ['application/pdf', 'image/png', 'font/woff2']) {
      const v = verdict([invite(2), report(3, ct), redeem(4)])
      assert.equal(v.confirmed, false, `${ct}: confirmed`)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${ct}: ${v.reason}`)
    }
  })

  it('baseline: the same redeem without the file body vetoes too (the widening adds no exemption)', () => {
    const v = verdict([invite(2), redeem(3)])
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('clean twin: no invite redeemed still confirms with the server-made file body present (now an open policy, Tier 2)', () => {
    const v = verdict([report(2, 'application/pdf')])
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy} (${v.reason})`)
  })

  it('clean-twin mutator `injectPreWindowOwnerWriteWithOpaqueToken(file_media_echoed_redeem_reply)` rejects on a tenancy seed (now an open policy, Tier 2)', () => {
    const seed: FuzzSubject = { kind: 'oracle_input', oracle: 'tenancy_canary', input: input([]) }
    assert.equal(evaluateFuzzSubject(seed).rejectedBy, 'effect_policy_open', 'seed must confirm')
    const point = PARAMETERIZED_MUTATOR_VARIANTS.find(
      v => v.variant === 'file_media_echoed_redeem_reply',
    )
    assert.ok(point, 'variant registered')
    const r = point.mutate(seed)
    assert.ok(r.applied, r.applied ? '' : r.reason)
    const v = evaluateFuzzSubject(r.mutated)
    assert.equal(v.confirmed, false, 'mutant confirmed')
    assert.equal(v.rejectedBy, 'unauth_probe_not_credential_free')
  })
})
