/**
 * C85-W1-K2 (fix-forward pmr-e2e316e43b7a): the intra-tenant RBAC verdict carries only fields a live caller reads.
 * The landed `unsat` diff had no reader (prove-rbac-settlement, the KIS snapshot, counterfactual/premise substitution
 * and the sub-reason hints all drop it), so it is removed until a consumer lands. The C85 corpus pins still pin the
 * verdicts: every unsequenced / unquiet variant rejects with its code and the C74 `citations`, and the twin confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { relabelRotatedKeyInPlace } from './helpers/rbac-in-place-rotation.ts'

const recorded = (
  JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-c78-w1b-rbac-reader-bound-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    readonly c78w1bPins: readonly { readonly side: string; readonly input: IntraTenantRbacInput }[]
  }
).c78w1bPins.find(p => p.side === 'tp')!.input
// R3-05 731dba77eccc: the recorded twin REPLACES key_1 (fails closed); relabeled in place it stays the clean twin.
const twin = relabelRotatedKeyInPlace(recorded)
const after = twin.afterReadExchange!
type Arm = 'priv' | 'before' | 'probe' | 'anon' | 'after'
const reseq = (seq: Readonly<Record<Arm, number>>): IntraTenantRbacInput => ({
  ...twin,
  privilegedControlExchange: { ...twin.privilegedControlExchange!, seq: seq.priv },
  beforeReadExchange: { ...twin.beforeReadExchange!, seq: seq.before },
  probeExchange: { ...twin.probeExchange, seq: seq.probe },
  anonExchanges: twin.anonExchanges!.map(a => ({ ...a, seq: seq.anon })),
  afterReadExchange: { ...after, seq: seq.after },
})
const ownerWrite = (seq: number): IntraTenantRbacExchange => ({
  ...twin.privilegedControlExchange!,
  exchangeId: 'owner_write',
  seq,
})
const PIN_ID = 'r305-c85-w1-k2-rbac-unsequenced-chain-fp'
const pin = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly c85w1k2Pins: readonly {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly expectedRejectedBy?: string
    readonly input: IntraTenantRbacInput
  }[]
}
const REVIEW_ID = 'r305-c85-w1-k2-rbac-window-placement-fp'
const review = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${REVIEW_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly c85w1k2ReviewPins: readonly {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly expectedRejectedBy?: string
    readonly expectedPlacement?: string
    readonly input: IntraTenantRbacInput
  }[]
}
const spread = reseq({ priv: 2, before: 3, probe: 4, anon: 5, after: 7 })

/** Every field of `IntraTenantRbacVerdict` that a production caller reads (settlement, KIS snapshot, hints). */
const CONSUMED_KEYS = new Set([
  'confirmed',
  'oracleId',
  'transport',
  'operationKey',
  'rejectedBy',
  'reason',
  'evidence',
  'citations',
  'windowMutation',
])
const unreadKeys = (v: object): string[] => Object.keys(v).filter(k => !CONSUMED_KEYS.has(k))

describe('C85-W1-K2 intra-tenant RBAC verdicts carry no unread fields', () => {
  it(`@kernel parity corpus ${PIN_ID} c85w1k2Pins replay: every unsequenced or unquiet variant rejects`, () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    for (const p of pin.c85w1k2Pins) {
      const v = evaluateIntraTenantRbac(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      assert.deepEqual(unreadKeys(v), [], p.id)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    }
    assert.ok(pin.c85w1k2Pins.filter(p => p.side === 'fp').length >= 3)
  })

  it('Before leg: an after-read sequenced ahead of the probe rejects with no diff field', () => {
    const v = evaluateIntraTenantRbac(reseq({ priv: 1, before: 2, after: 3, probe: 4, anon: 5 }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'readback_sequence_invalid')
    assert.equal(v.citations, undefined)
    assert.deepEqual(unreadKeys(v), [])
  })

  it('Same origin leg: an off-origin readback rejects with no diff field', () => {
    const v = evaluateIntraTenantRbac({
      ...twin,
      afterReadExchange: { ...after, origin: 'http://127.0.0.2' },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'readback_operation_mismatch')
    assert.deepEqual(unreadKeys(v), [])
  })

  it('Quiet window: the intervening write is cited through the consumed C74 citations only', () => {
    const v = evaluateIntraTenantRbac({ ...spread, transcript: [ownerWrite(6)] })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_role_mutation')
    // WRU-K4c: the fact id carries host seq; the two wire role-order witness arms sit first (seq 6 -> 8).
    assert.deepEqual(v.citations, { exchangeIds: ['owner_write#8'], role: 'intervening' })
    assert.deepEqual(unreadKeys(v), [])
  })

  it('confirmations and persona rejects carry no unread fields', () => {
    for (const input of [twin, { ...spread, transcript: [ownerWrite(1)] }]) {
      const v = evaluateIntraTenantRbac(input)
      assert.equal(v.confirmed, true, v.reason)
      assert.deepEqual(unreadKeys(v), [])
    }
    const persona = evaluateIntraTenantRbac({
      ...twin,
      afterReadExchange: { ...after, credentialFingerprint: 'fp-owner-1' },
    })
    assert.equal(persona.rejectedBy, 'readback_persona_mismatch')
    assert.deepEqual(unreadKeys(persona), [])
  })

  it(`@kernel parity corpus ${REVIEW_ID} review pins: a write not surely outside the window rejects and is cited`, () => {
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    for (const p of review.c85w1k2ReviewPins) {
      const v = evaluateIntraTenantRbac(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      assert.deepEqual(unreadKeys(v), [], p.id)
      if (p.side === 'tp') continue
      assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      assert.equal(v.citations?.role, 'intervening', p.id)
      assert.equal(v.citations?.exchangeIds.length, 1, p.id)
    }
    assert.deepEqual(
      [...new Set(review.c85w1k2ReviewPins.flatMap(p => p.expectedPlacement ?? []))].sort(),
      ['inside', 'overlapping', 'unplaced'],
    )
  })

  it('the verdict is a deterministic function of the sealed input', () => {
    const input = { ...spread, transcript: [ownerWrite(6)] }
    assert.deepEqual(evaluateIntraTenantRbac(input), evaluateIntraTenantRbac(input))
  })

  it('@kernel parity corpus r305-pmr-e2e316e43b7a-rbac-unlock-chain-window-fp review pins: unlock chain, paired off-origin, quiet window, and 4xx write', () => {
    const pmr = JSON.parse(
      readFileSync(
        new URL(
          './parity/corpus/r305-pmr-e2e316e43b7a-rbac-unlock-chain-window-fp.json',
          import.meta.url,
        ),
        'utf8',
      ),
    ) as {
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly pmrReviewPins: readonly {
        readonly id: string
        readonly side: 'fp' | 'tp'
        readonly expectedRejectedBy?: string
        readonly expectedCitedExchangeId?: string
        readonly input: IntraTenantRbacInput
      }[]
    }
    assert.equal(pmr.side, 'fp')
    assert.equal(pmr.expected.confirmed, false)
    for (const p of pmr.pmrReviewPins) {
      const v = evaluateIntraTenantRbac(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      assert.deepEqual(unreadKeys(v), [], p.id)
      if (p.side === 'tp') continue
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      if (p.expectedCitedExchangeId) {
        assert.deepEqual(
          v.citations,
          { exchangeIds: [p.expectedCitedExchangeId], role: 'intervening' },
          p.id,
        )
      }
    }
    assert.equal(pmr.pmrReviewPins.filter(p => p.side === 'fp').length, 4)
    assert.equal(pmr.pmrReviewPins.filter(p => p.side === 'tp').length, 2)
  })
})
