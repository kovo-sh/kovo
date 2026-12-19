// @kernel
/**
 * QA-00A3229A9-N12: `temporal_revocation` grant / share revocations read the revoked target's served body
 * (`revocationEffect.before`) to bind a retained leaf to the grant. A cut or unobservable served body is missing
 * evidence: it must reject with the non-refuting `grant_witness_leaves_truncated`, never fall through to the refuted
 * `retained_leaf_not_from_revoked_grant` (which asserts the kernel observed the leaf was not the target's data).
 * The rejecting corpus case `r305-qa-00a3229a9-temporal-grant-target-unobserved-fp` carries the same variants.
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
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const T = 'https://app.target.test'
const xch = (
  id: string,
  seq: number,
  path: string,
  status: number,
  o: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(`n12tr-${id}`),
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
const LINKS = '{"links":[{"url":"https://owner-only.example/plan-n12","name":"Owner plan draft"}]}'
const COLLECTION =
  '{"collection":{"id":7,"name":"Owner research","links":["https://owner-only.example/plan-n12"]}}'
const L = '/api/links?collection=7',
  C = '/api/collections/7'

function grantInput(before: WitnessedWireExchange): TemporalRevocationInput {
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
    revocationEffect: { before, after: xch('ea', 7, C, 404, { ...member, responseBody: DENIED }) },
    revocationEvent: xch('rev', 6, `${C}/members/member`, 204, { ...owner, method: 'DELETE' }),
    postRevokeReplay: xch('replay', 8, L, 200, { ...member, responseBody: LINKS }),
  }
}
const before = (o: Partial<WitnessedWireExchange>): WitnessedWireExchange =>
  xch(`eb-${Object.keys(o).join('-')}`, 5, C, 200, { ...member, ...o })

describe('temporal_revocation grant target served body unobserved (@kernel)', () => {
  it('TP: an observed served body that carries the retained leaf confirms', () => {
    const v = evaluateTemporalRevocation(grantInput(before({ responseBody: COLLECTION })))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
  const unobserved: ReadonlyArray<readonly [string, Partial<WitnessedWireExchange>]> = [
    [
      'cut short of its Content-Length',
      { responseHeaders: { 'content-length': '4096' }, responseBody: COLLECTION },
    ],
    [
      'binary-only',
      {
        responseBodyBase64: Buffer.from(COLLECTION).toString('base64'),
        responseBodyTruncated: false,
      },
    ],
    ['unrecorded', { responseBody: null }],
  ]
  for (const [label, o] of unobserved) {
    it(`FP: a ${label} served body is a gap, not a refutation`, () => {
      const v = evaluateTemporalRevocation(grantInput(before(o)))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'grant_witness_leaves_truncated', v.reason)
      assert.notEqual(classifyKernelRejectCode(v.rejectedBy!), 'refuted')
    })
  }
  it('FP: an observed served body that lacks the retained leaf still refutes', () => {
    const v = evaluateTemporalRevocation(
      grantInput(before({ responseBody: '{"collection":{"id":7}}' })),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'retained_leaf_not_from_revoked_grant')
    assert.equal(classifyKernelRejectCode(v.rejectedBy!), 'refuted')
  })
})

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const CASE_ID = 'r305-qa-00a3229a9-temporal-grant-target-unobserved-fp'
const pinCase = JSON.parse(
  readFileSync(
    join(
      resolve(dirname(fileURLToPath(import.meta.url)), '..'),
      'tests',
      'parity',
      'corpus',
      `${CASE_ID}.json`,
    ),
    'utf8',
  ),
) as { id: string; side: string; expected: { confirmed: boolean }; c23Pins: readonly Pin[] }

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

describe('temporal_revocation grant target unobserved corpus pins (@kernel)', () => {
  it('the corpus case is a rejecting FP case with a confirming clean twin', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.c23Pins.some(p => p.side === 'fp'))
    assert.ok(pinCase.c23Pins.some(p => p.side === 'tp'))
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateUniversalImpact(brand(p.request))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false, `${p.id}: unbranded JSON`)
    })
  }
})
