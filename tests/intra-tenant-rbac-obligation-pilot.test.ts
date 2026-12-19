/**
 * C78-W1B Pilot B: the intra-tenant RBAC readback chain runs on the proof-obligation IR (`rbacChainSpec`). Every
 * readback branch verifies only through a discharged chain: sealed `Before` legs (before < probe < after), a `Same`
 * origin leg, one bound reader, and a `Quiet` window for intervening writes.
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

interface PilotPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const CASE_ID = 'r305-c78-w1b-rbac-reader-bound-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly c78w1bPins: readonly PilotPin[]
}
// R3-05 731dba77eccc: the recorded TP twin REPLACES key_1 (no stable record id) and now fails closed; the pilot
// replays the same chain with key_1 relabeled in place.
const inPlace = relabelRotatedKeyInPlace
const ROTATED_TP = corpus.c78w1bPins.find(p => p.side === 'tp')!
const twin = inPlace(ROTATED_TP.input)
const after = twin.afterReadExchange!
const reread = (x: Partial<IntraTenantRbacExchange>): IntraTenantRbacInput => ({
  ...twin,
  afterReadExchange: { ...after, ...x },
})
/** The twin with host sequence numbers re-stamped per arm (`priv`, `before`, `probe`, `anon`, `after`). */
const reseq = (seq: Readonly<Record<'priv' | 'before' | 'probe' | 'anon' | 'after', number>>) => ({
  ...twin,
  privilegedControlExchange: { ...twin.privilegedControlExchange!, seq: seq.priv },
  beforeReadExchange: { ...twin.beforeReadExchange!, seq: seq.before },
  probeExchange: { ...twin.probeExchange, seq: seq.probe },
  anonExchanges: twin.anonExchanges!.map(a => ({ ...a, seq: seq.anon })),
  afterReadExchange: { ...after, seq: seq.after },
})
const verdict = (input: IntraTenantRbacInput) => {
  const v = evaluateIntraTenantRbac(input)
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy, citations: v.citations }
}

describe('C78-W1B intra-tenant RBAC readback chain on the obligation IR', () => {
  it(`@kernel parity corpus ${CASE_ID} c78w1bPins replay`, () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.c78w1bPins.some(p => p.side === 'fp'))
    // The recorded rotation itself now fails closed before the readback chain (no stable record id).
    assert.equal(evaluateIntraTenantRbac(ROTATED_TP.input).rejectedBy, 'missing_readback_field')
    for (const p of corpus.c78w1bPins) {
      const v = evaluateIntraTenantRbac(inPlace(p.input))
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.expectedRejectedBy) assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      assert.equal(v.evidence.readbackVerified, p.side === 'tp', p.id)
    }
  })

  it('Before legs: an after-read sequenced before the probe or overlapping it never verifies', () => {
    assert.deepEqual(verdict(reseq({ priv: 1, before: 2, after: 3, probe: 4, anon: 5 })), {
      confirmed: false,
      rejectedBy: 'readback_sequence_invalid',
      citations: undefined,
    })
    const stamped = (x: IntraTenantRbacExchange, sentOrder: number, doneOrder: number) => ({
      ...x,
      sentOrder,
      doneOrder,
    })
    const overlap: IntraTenantRbacInput = {
      ...twin,
      privilegedControlExchange: stamped(twin.privilegedControlExchange!, 1, 2),
      beforeReadExchange: stamped(twin.beforeReadExchange!, 3, 4),
      probeExchange: stamped(twin.probeExchange, 5, 9),
      anonExchanges: twin.anonExchanges!.map(a => stamped(a, 10, 11)),
      // Sent before the probe's response landed: its read may predate the write.
      afterReadExchange: stamped(after, 8, 12),
    }
    assert.equal(verdict(overlap).rejectedBy, 'readback_sequence_invalid')
    const ordered = { ...overlap, afterReadExchange: stamped(after, 12, 13) }
    assert.equal(verdict(ordered).confirmed, true)
  })

  it('Same origin leg: a readback on another origin never pairs with the baseline', () => {
    const v = verdict(reread({ origin: 'http://127.0.0.2' }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'readback_operation_mismatch')
  })

  it('reader binding: one named persona whose credential is never provably distinct', () => {
    const owner = twin.beforeReadExchange!
    const fp = (b: string, a: string): IntraTenantRbacInput => ({
      ...twin,
      beforeReadExchange: { ...owner, credentialFingerprint: b },
      afterReadExchange: { ...after, credentialFingerprint: a },
    })
    assert.equal(verdict(fp('fp-owner-1', 'fp-owner-2')).rejectedBy, 'readback_persona_mismatch')
    assert.equal(verdict(fp('fp-owner-1', 'fp-owner-1')).confirmed, true)
    const cookie = (v: string) => ({ cookie: `sid=${v}` })
    const keyed = (b: string, a: string): IntraTenantRbacInput => ({
      ...twin,
      beforeReadExchange: { ...owner, requestHeaders: cookie(b) },
      afterReadExchange: { ...after, requestHeaders: cookie(a) },
    })
    assert.equal(verdict(keyed('owner-1', 'owner-2')).rejectedBy, 'readback_persona_mismatch')
    assert.equal(verdict(keyed('owner-1', 'owner-1')).confirmed, true)
  })

  it('Quiet window: a write between the readbacks is cited; one before the baseline is outside', () => {
    const write = (seq: number): IntraTenantRbacExchange => ({
      ...twin.privilegedControlExchange!,
      exchangeId: 'owner_write',
      seq,
    })
    const spread = reseq({ priv: 2, before: 3, probe: 4, anon: 5, after: 7 })
    const inside = verdict({ ...spread, transcript: [write(6)] })
    assert.equal(inside.confirmed, false)
    assert.equal(inside.rejectedBy, 'intervening_role_mutation')
    assert.equal(inside.citations?.role, 'intervening')
    assert.equal(verdict({ ...spread, transcript: [write(1)] }).confirmed, true)
    assert.equal(verdict({ ...spread, transcript: [] }).confirmed, true)
  })

  it('@kernel R3-05 review: asymmetric credential custody, one-sided fingerprint, and paired off-origin readbacks reject', () => {
    const REVIEW_CASE_ID = 'r305-c78-w1b-rbac-review-asymmetric-cred-origin-fp'
    const reviewCorpus = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${REVIEW_CASE_ID}.json`, import.meta.url), 'utf8'),
    ) as {
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly c78w1bReviewPins: readonly PilotPin[]
    }
    assert.equal(reviewCorpus.side, 'fp')
    assert.equal(reviewCorpus.expected.confirmed, false)
    assert.ok(reviewCorpus.c78w1bReviewPins.some(p => p.side === 'fp'))
    for (const p of reviewCorpus.c78w1bReviewPins) {
      const v = evaluateIntraTenantRbac(inPlace(p.input))
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.expectedRejectedBy) assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      assert.equal(v.evidence.readbackVerified, p.side === 'tp', p.id)
    }

    const owner = twin.beforeReadExchange!
    const pairHdrs = (
      bh: Record<string, string>,
      ah: Record<string, string>,
    ): IntraTenantRbacInput => ({
      ...twin,
      beforeReadExchange: { ...owner, requestHeaders: bh },
      afterReadExchange: { ...after, requestHeaders: ah },
    })
    const keyed = { cookie: 'sid=owner-1' }
    const masked = { cookie: 'sid=[redacted]' }
    const empty = {}
    // Asymmetric credential custody across the pair never binds as one reader.
    for (const [label, bh, ah] of [
      ['keyed vs none', keyed, empty],
      ['none vs keyed', empty, keyed],
      ['masked vs none', masked, empty],
      ['none vs masked', empty, masked],
      ['keyed vs masked', keyed, masked],
      ['masked vs keyed', masked, keyed],
    ] as const) {
      assert.equal(verdict(pairHdrs(bh, ah)).rejectedBy, 'readback_persona_mismatch', label)
    }
    // Symmetric broker-masked headers on the same persona still confirm.
    assert.equal(verdict(pairHdrs(masked, masked)).confirmed, true)
    // One-sided broker fingerprint never binds.
    assert.equal(
      verdict({ ...twin, beforeReadExchange: { ...owner, credentialFingerprint: 'fp-owner-1' } })
        .rejectedBy,
      'readback_persona_mismatch',
    )
    assert.equal(
      verdict({ ...twin, afterReadExchange: { ...after, credentialFingerprint: 'fp-owner-1' } })
        .rejectedBy,
      'readback_persona_mismatch',
    )
    // Paired off-origin readbacks (before.origin === after.origin !== probe.origin) reject.
    assert.equal(
      verdict({
        ...twin,
        beforeReadExchange: { ...owner, origin: 'http://127.0.0.2' },
        afterReadExchange: { ...after, origin: 'http://127.0.0.2' },
      }).rejectedBy,
      'readback_operation_mismatch',
    )
  })
})
