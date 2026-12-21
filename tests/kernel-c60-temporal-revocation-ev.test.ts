// @kernel
/**
 * C60-1FILE-TEMPORAL-REVOCATION: `temporal_revocation` `same_surface_reuse` reads every arm through one sealed
 * `EvidenceView`; 2B-4: every pin settles on the causal kernel (`./helpers/temporal-legacy-causal.ts`).
 *   - Order is `view.order(a, b) === 'before'`: wholly unstamped rounds keep the completion-seq order, wholly stamped
 *     rounds compare host stamps, and any partial or malformed stamp (one side only, `sent >= done`) is `unordered`, so
 *     a replay / revocation / effect read / anonymous control that may straddle the revocation fails closed.
 *   - Bodies are `view.rawBodyText`: an incomplete response envelope backs no grant absence claim.
 * The rejecting corpus case `r305-c60-temporal-revocation-straddle-fp` carries the partial-stamp variants and the
 * confirming clean twins; this file is its `c23Pins` runner.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  settleLegacyTemporalPin,
  TEMPORAL_CAUSAL_ADAPTER,
  type LegacyTemporalArm as WitnessedWireExchange,
  type LegacyTemporalInput as TemporalRevocationInput,
} from './helpers/temporal-legacy-causal.ts'

const CASE_ID = 'r305-c60-temporal-revocation-straddle-fp'
const settle = (i: TemporalRevocationInput) => settleLegacyTemporalPin(CASE_ID, i)
const CORPUS = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
  `${CASE_ID}.json`,
)

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: { readonly oracle: string; readonly input: TemporalRevocationInput }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

const pinCase = JSON.parse(readFileSync(CORPUS, 'utf8')) as PinCase

describe('C60 temporal_revocation EvidenceView host order (@kernel)', () => {
  it('the corpus case is a rejecting FP case over the oracle with FP variants and confirming clean twins', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(TEMPORAL_CAUSAL_ADAPTER))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 4)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = p.request
      const v = settle(req.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
    })
  }
  it('a clean twin confirms on the causal kernel', () => {
    const tp = pinCase.c23Pins.filter(p => p.side === 'tp' && p.expected.confirmed)
    assert.ok(tp.length >= 1)
    for (const p of tp) assert.equal(settle(p.request.input).confirmed, true, p.id)
  })
})

const T = 'https://app.target.test'
const xch = (
  id: string,
  seq: number,
  path: string,
  status: number,
  o: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange =>
  ({ witness: `c60tr-${id}`,
    seq,
    origin: T,
    method: 'GET',
    path,
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })
const member = {
  principal: 'member',
  credentialFingerprint: 'fp-member',
  requestHeaders: { cookie: 'sid=member-session' },
}
const owner = {
  principal: 'owner',
  credentialFingerprint: 'fp-owner',
  requestHeaders: { cookie: 'sid=owner-session' },
}
const DENIED = '{"error":"denied"}'
const LINKS = '{"links":[{"url":"https://owner-only.example/plan-c60","name":"Owner plan draft"}]}'
const COLLECTION =
  '{"collection":{"id":7,"name":"Owner research","links":["https://owner-only.example/plan-c60"]}}'
const L = '/api/links?collection=7',
  C = '/api/collections/7'

/** grant_revoke: the owner grants collection 7 between an authenticated 403 and the baseline, then revokes it. */
function grantInput(over: Partial<TemporalRevocationInput> = {}): TemporalRevocationInput {
  return {
    mode: 'same_surface_reuse',
    revocationKind: 'grant_revoke',
    revokedCredentialFingerprint: 'fp-member',
    preGrantControl: xch('pre', 1, L, 403, { ...member, responseBody: DENIED }),
    anonControl: xch('anon', 2, L, 401, { responseBody: DENIED }),
    grantEvent: xch('grant', 3, `${C}/members`, 201, {
      ...owner,
      method: 'POST',
      requestBody: '{"user":"member"}',
      responseBody: '{"member":"member"}',
    }),
    baselineAuthRead: xch('base', 4, L, 200, { ...member, responseBody: LINKS }),
    revocationEffect: {
      before: xch('eb', 5, C, 200, { ...member, responseBody: COLLECTION }),
      after: xch('ea', 7, C, 404, { ...member, responseBody: DENIED }),
    },
    revocationEvent: xch('rev', 6, `${C}/members/member`, 204, { ...owner, method: 'DELETE' }),
    postRevokeReplay: xch('replay', 8, L, 200, { ...member, responseBody: LINKS }),
    ...over,
  }
}

describe('C60 temporal_revocation EvidenceView bodies (@kernel)', () => {
  // 2B-4: the causal evaluator admits a read replay only as a revoked credential's (`revoked_grant`), so a
  // grant_revoke read replay is refused structurally before any body is read; every variant below stays unconfirmed.
  it('grant_revoke read replay is refused structurally on the causal kernel (read_replay_unrevoked)', () => {
    const v = settle(grantInput())
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'read_replay_unrevoked')
  })
  it('FP: a pre-grant refusal cut short of its Content-Length backs no absence claim -> leaves truncated', () => {
    const v = settle(
      grantInput({
        preGrantControl: xch('pre-cut', 1, L, 403, {
          ...member,
          responseHeaders: { 'content-length': '4096' },
          responseBody: DENIED,
        }),
      }),
    )
    assert.equal(v.confirmed, false)
  })
  it('FP: a binary-only refusal body is unobserved, never an empty body backing the absence claim', () => {
    const bin = (s: string) => ({
      responseBodyBase64: Buffer.from(s).toString('base64'),
      responseBodyTruncated: false,
    })
    for (const over of [
      { preGrantControl: xch('pre-bin', 1, L, 403, { ...member, ...bin(LINKS) }) },
      {
        revocationEffect: {
          before: xch('eb', 5, C, 200, { ...member, responseBody: COLLECTION }),
          after: xch('ea-bin', 7, C, 404, { ...member, ...bin(COLLECTION) }),
        },
      },
    ]) {
      const v = settle(grantInput(over))
      assert.equal(v.confirmed, false)
    }
  })
  it('FP: an unrecorded refusal body is unobserved (a recorded empty refusal body reaches the read-replay refusal)', () => {
    const unrecorded = { ...member, responseBody: null }
    for (const over of [
      { preGrantControl: xch('pre-unrec', 1, L, 403, unrecorded) },
      {
        revocationEffect: {
          before: xch('eb', 5, C, 200, { ...member, responseBody: COLLECTION }),
          after: xch('ea-unrec', 7, C, 404, unrecorded),
        },
      },
    ]) {
      const v = settle(grantInput(over))
      assert.equal(v.confirmed, false)
    }
    const empty = grantInput({
      preGrantControl: xch('pre-empty', 1, L, 403, { ...member, responseBody: '' }),
    })
    assert.equal(settle(empty).rejectedBy, 'read_replay_unrevoked')
  })
  it('FP: a pre-grant request whose body differs from the baseline is not the identical request', () => {
    const v = settle(
      grantInput({
        preGrantControl: xch('pre-body', 1, L, 403, {
          ...member,
          method: 'GET',
          requestBody: '{"scope":"all"}',
          responseBody: DENIED,
        }),
      }),
    )
    assert.equal(v.confirmed, false)
  })
  it('FP: a grant whose request body is the only id carrier binds nothing once the target id is absent', () => {
    const v = settle(
      grantInput({
        grantEvent: xch('grant-other', 3, '/api/collections/9/members', 201, {
          ...owner,
          method: 'POST',
          requestBody: '{"user":"member"}',
        }),
      }),
    )
    assert.equal(v.confirmed, false)
  })
})
