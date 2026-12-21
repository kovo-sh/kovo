/**
 * P2-2B-Pre-4k4: legacy `temporal-revocation.ts` FP parity on the causal `temporal_revocation` adapter and the
 * `credential_custody` judge, before 2B-4 deletes the legacy oracle. Every pin of
 * `r305-p2-2bpre4k4-temporal-fp-seals-fp` settles through the kernel facade (`createKernel().evaluateCausalProof`):
 *  - FP seals (all reject): an anonymous control answering `404` / `5xx`, a credential revocation whose effect refuses
 *    the replayed surface itself, an anonymous control sent while the revocation was in flight, a `3xx` effect that is
 *    no account-scoped login challenge, a fresh login granted after the baseline or minting G0's value under another
 *    cookie name, and a partially stamped / malformed host-order arm (unordered, never `seq`-ordered).
 *  - TP (confirm only beside `servedBefore -> deniedAfter`): an empty-bodied `200` revoke, a `302` login-challenge
 *    `deniedAfter`, a fresh-login password reset and a wholly stamped sequential round.
 * The judge-direct block pins the `credential_custody` re-derivation on its own (the cited-boundary path reaches it
 * without the adapter): an empty `200` revoke with no independently served baseline, a non-challenge `3xx` effect and
 * a malformed stamp all reject there too.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { TemporalRevocationCausalRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { judgeCredentialCustody } from '../src/server/kernel/causal/credential-custody.ts'
import type { CausalRejectCode } from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const CASE = 'r305-p2-2bpre4k4-temporal-fp-seals-fp'
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: TemporalRevocationCausalRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: CausalRejectCode
    readonly reason?: string
  }
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly causalSealerPins: readonly Pin[]
}
const pin = (id: string): Pin => {
  const p = corpus.causalSealerPins.find(x => x.id === id)
  assert.ok(p, id)
  return p
}
const missOf = (u: object): string =>
  'cause' in u
    ? String((u as { readonly code?: unknown }).code)
    : String((u as { readonly reason?: unknown }).reason)

describe('P2-2B-Pre-4k4: temporal_revocation FP seals and guarded TP behaviors (@kernel)', () => {
  test('the corpus is a rejecting fp case pinning all six seal classes and both guarded TPs', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of [
      'src/server/kernel/causal/adapters/temporal-revocation-adapter.ts',
      'src/server/kernel/causal/credential-custody.ts',
    ])
      assert.ok(corpus.covers.files.includes(f), f)
    const reasons = new Set(
      corpus.causalSealerPins.filter(p => p.side === 'fp').map(p => p.expected.reason),
    )
    for (const r of [
      'anon_control_inconclusive',
      'revocation_effect_on_replayed_surface',
      'anon_control_straddles_revocation',
      'revocation_effect_redirect_not_login_challenge',
      'fresh_login_after_baseline',
      'fresh_login_granted_not_minting',
      'host_order_partially_stamped',
    ])
      assert.ok(reasons.has(r), r)
    for (const id of [
      'p2-2bpre4k4-empty-200-revoke-served-then-denied-tp',
      'p2-2bpre4k4-login-challenge-302-denied-after-tp',
    ])
      assert.equal(pin(id).side, 'tp')
  })

  const kernel = createKernel()
  for (const p of corpus.causalSealerPins)
    test(`${p.side} ${p.id}`, () => {
      const r = kernel.evaluateCausalProof(p.request)
      assert.equal(r.ok, p.expected.confirmed, JSON.stringify(r))
      if (r.ok) return
      assert.equal(r.rejectCode, p.expected.rejectCode)
      assert.equal(missOf(r.unsat), p.expected.reason)
    })

  test('the in-flight anonymous control is the only edit from a confirming stamped round', () => {
    const inflight = pin('p2-2bpre4k4-anon-control-sent-while-logout-in-flight').request
    const anon = inflight.ledger.find(x => x.exchangeId === inflight.control.ctrl)
    const revoke = inflight.ledger.find(x => x.exchangeId === inflight.revoke)
    assert.ok(anon && revoke)
    assert.ok(anon.sentOrder! < revoke.doneOrder! && revoke.sentOrder! < anon.doneOrder!)
  })

  test('a partial stamp is the only edit from the confirming unstamped baseline', () => {
    const base = pin('p2-2bpre4k4-token-revoke-401-tp').request.ledger
    for (const id of [
      'p2-2bpre4k4-replay-one-sided-stamp-in-unstamped-round',
      'p2-2bpre4k4-revoke-malformed-stamp-sent-after-done',
    ]) {
      const ledger = pin(id).request.ledger
      const edited = ledger.filter((x, i) => JSON.stringify(x) !== JSON.stringify(base[i]))
      assert.equal(edited.length, 1, id)
      const { sentOrder, doneOrder, ...rest } = edited[0]!
      assert.ok(sentOrder !== undefined || doneOrder !== undefined)
      assert.deepEqual(rest, base[ledger.indexOf(edited[0]!)], id)
    }
  })
})

// ---- the credential_custody judge re-derives every guard itself (the cited-boundary path skips the adapter) ----

function project(ledger: readonly RawFactExchangeInput[]) {
  const facts = buildEvidenceFactGraph({ exchanges: ledger }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arm = (id: string): CustodyArm => {
    const f = facts.find(x => x.exchangeId === id)
    const a = f && p.arm(f)
    assert.ok(a, id)
    return a
  }
  return { p, arm }
}

function judge(req: TemporalRevocationCausalRequest, ledger = req.ledger) {
  const { p, arm } = project(ledger)
  const w = req.effectWitness
  assert.equal(w.kind, 'served_then_denied')
  if (w.kind !== 'served_then_denied') return null
  const standing = {
    kind: 'revoked_grant',
    revoke: arm(req.revoke),
    deniedAfter: arm(w.deniedAfter),
  } as const
  return judgeCredentialCustody(p, arm(req.postRevokeReplay), standing)
}

describe('P2-2B-Pre-4k4: credential_custody judge guards (@kernel)', () => {
  test('TP: an empty 200 revoke stands on an independently served baseline of the effect request', () => {
    assert.equal(judge(pin('p2-2bpre4k4-empty-200-revoke-served-then-denied-tp').request), null)
  })

  test('FP: an empty 200 revoke with no served baseline of the effect request is no acknowledged revocation', () => {
    const req = pin('p2-2bpre4k4-empty-200-revoke-served-then-denied-tp').request
    const w = req.effectWitness
    assert.equal(w.kind, 'served_then_denied')
    if (w.kind !== 'served_then_denied') return
    // The served baseline now reads another surface: nothing served the effect's very request before the revoke.
    const ledger = req.ledger.map(x =>
      x.exchangeId === w.servedBefore ? { ...x, pathAndQuery: '/api/profile' } : x,
    )
    const miss = judge(req, ledger)
    assert.deepEqual(miss, { kind: 'reason', reason: 'revocation_effect_baseline_unwitnessed' })
  })

  test('TP: a 302 login-challenge effect is a credential refusal', () => {
    assert.equal(judge(pin('p2-2bpre4k4-login-challenge-302-denied-after-tp').request), null)
  })

  for (const id of [
    'p2-2bpre4k4-forbidden-redirect-resource-scoped-logout',
    'p2-2bpre4k4-login-redirect-naming-resource',
  ])
    test(`FP ${id}: the judge never credits a non-challenge 3xx effect`, () => {
      const miss = judge(pin(id).request)
      assert.deepEqual(miss, {
        kind: 'reason',
        reason: 'revocation_effect_redirect_not_login_challenge',
      })
    })

  test('FP: a malformed host-order stamp on a judged arm is unordered, never seq-ordered', () => {
    const miss = judge(pin('p2-2bpre4k4-revoke-malformed-stamp-sent-after-done').request)
    assert.deepEqual(miss, { kind: 'reason', reason: 'revocation_host_order_malformed' })
    const oneSided = judge(pin('p2-2bpre4k4-replay-one-sided-stamp-in-unstamped-round').request)
    assert.deepEqual(oneSided, { kind: 'reason', reason: 'revocation_host_order_malformed' })
  })

  test('the fact graph keeps a malformed stamp apart from an unstamped exchange', () => {
    const base = { method: 'GET', pathAndQuery: '/api/me', status: 200 }
    const facts = buildEvidenceFactGraph({
      exchanges: [
        { ...base, exchangeId: 'a', seq: 1 },
        { ...base, exchangeId: 'b', seq: 2, sentOrder: 3, doneOrder: 9 },
        { ...base, exchangeId: 'c', seq: 3, sentOrder: 7 },
        { ...base, exchangeId: 'd', seq: 4, doneOrder: 7 },
        { ...base, exchangeId: 'e', seq: 5, sentOrder: 9, doneOrder: 9 },
        { ...base, exchangeId: 'f', seq: 6, sentOrder: -1, doneOrder: 4 },
      ],
    }).exchanges
    assert.deepEqual(
      facts.map(f => [f.exchangeId, f.hostOrderStamp, f.hostOrder === null]),
      [
        ['a', 'unstamped', true],
        ['b', 'stamped', false],
        ['c', 'malformed', true],
        ['d', 'malformed', true],
        ['e', 'malformed', true],
        ['f', 'malformed', true],
      ],
    )
  })
})
