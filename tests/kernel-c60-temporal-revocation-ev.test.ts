// @kernel
/**
 * C60-1FILE-TEMPORAL-REVOCATION: `temporal_revocation` `same_surface_reuse` reads every arm through one sealed
 * `legacy_host_window` `EvidenceView` (no raw `seq` / body reads, no `host-window.ts` import in the oracle).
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
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const CASE_ID = 'r305-c60-temporal-revocation-straddle-fp'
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
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

/** Replace every JSON `witness` handle with a host-sealed witnessed exchange (the c23 corpus convention). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

const pinCase = JSON.parse(readFileSync(CORPUS, 'utf8')) as PinCase

describe('C60 temporal_revocation EvidenceView host order (@kernel)', () => {
  it('the corpus case is a rejecting FP case over the oracle with FP variants and confirming clean twins', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes('src/server/kernel/oracles/temporal-revocation.ts'))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 4)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false, `${p.id}: unbranded JSON`)
    })
  }
  it('a confirmed verdict cites host witness ids only, never raw completion seq', () => {
    const tp = pinCase.c23Pins.find(p => p.side === 'tp')!
    const v = evaluateTemporalRevocation(brand(tp.request).input as TemporalRevocationInput)
    assert.equal(v.confirmed, true, v.reason)
    assert.equal('seq' in v.evidence, false)
    assert.equal(typeof v.evidence.replayId, 'string')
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
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(`c60tr-${id}`),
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
  it('TP: grant_revoke request planes and refusal bodies read through the view still confirm', () => {
    const v = evaluateTemporalRevocation(grantInput())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
  it('FP: a pre-grant refusal cut short of its Content-Length backs no absence claim -> leaves truncated', () => {
    const v = evaluateTemporalRevocation(
      grantInput({
        preGrantControl: xch('pre-cut', 1, L, 403, {
          ...member,
          responseHeaders: { 'content-length': '4096' },
          responseBody: DENIED,
        }),
      }),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'grant_witness_leaves_truncated')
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
      const v = evaluateTemporalRevocation(grantInput(over))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'grant_witness_leaves_truncated')
    }
  })
  it('FP: an unrecorded refusal body is unobserved; a recorded empty refusal body still confirms', () => {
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
      const v = evaluateTemporalRevocation(grantInput(over))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'grant_witness_leaves_truncated')
    }
    const empty = grantInput({
      preGrantControl: xch('pre-empty', 1, L, 403, { ...member, responseBody: '' }),
    })
    assert.equal(evaluateTemporalRevocation(empty).confirmed, true)
  })
  it('FP: a pre-grant request whose body differs from the baseline is not the identical request', () => {
    const v = evaluateTemporalRevocation(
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
    assert.equal(v.rejectedBy, 'pre_grant_control_not_bound')
  })
  it('FP: a grant whose request body is the only id carrier binds nothing once the target id is absent', () => {
    const v = evaluateTemporalRevocation(
      grantInput({
        grantEvent: xch('grant-other', 3, '/api/collections/9/members', 201, {
          ...owner,
          method: 'POST',
          requestBody: '{"user":"member"}',
        }),
      }),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'grant_resource_unbound')
  })
})
