/**
 * Gap 4a (<1s, `$0`): the causal kernel's denial-arm order (`armOrderOf`) fails closed. Gap 2A Blocker 2: the
 * cross-tenant typed delta behind an owner canary (`canaryCustody: owner_canary_veto`, the legacy victim-canary round
 * the causal kernel only vetoes) is the sole `either_side` order; a standalone canary-less one is `control_first`
 * anchored on its round baseline, and `count_dose`, `twin_delete`, `read_disclosure` and any future (or cast)
 * dimension-bounded effect kind get unanchored `control_first`, so an unsafe-method denial arm recorded after the probe
 * is `control_after_probe`, never a control. The corpus pins replay a repeated-transition `count_dose`
 * (`r305-gap4a-count-dose-control-after-probe-fp`) and a standalone canary-less cross-tenant note PATCH
 * (`r305-gap2a-b2-standalone-canaryless-control-after-probe-fp`) through the facade.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  ActorEntitlement,
  DimensionBoundedEffect,
} from '../src/server/kernel/causal/evaluator-helpers.ts'
import { armOrderOf } from '../src/server/kernel/causal/evaluator-stage-kit.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import type { BoundaryDimension } from '../src/server/kernel/causal/neg-control.ts'
import type { CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const arm = (exchangeId: string) => ({ fact: { exchangeId } }) as unknown as CustodyArm
const probe = arm('probe')
const baseline = arm('baseline')
const effectOf = (kind: string, rest: object = {}): DimensionBoundedEffect =>
  ({ kind, ...rest }) as unknown as DimensionBoundedEffect
const victim = (kind: 'owner_canary_veto' | 'standalone'): ActorEntitlement<BoundaryDimension> => ({
  kind: 'victim_tenancy',
  victim: arm('create'),
  tenancy: 'cross_tenant',
  canaryCustody: { kind },
})
const ENTITLEMENTS = {
  owner_canary_veto: victim('owner_canary_veto'),
  standalone: victim('standalone'),
  credential_custody: { kind: 'credential_custody', standing: { kind: 'never_issued' } },
  outranked_peer_denied: { kind: 'outranked_peer_denied', victim: arm('create') },
} as unknown as Readonly<Record<string, ActorEntitlement<BoundaryDimension>>>
const UNANCHORED = { kind: 'control_first', reRead: null } as const

describe('Gap 4a: armOrderOf fails closed to pre-probe ordering', () => {
  for (const kind of ['count_dose', 'twin_delete', 'read_disclosure', 'future_unknown_effect'])
    for (const [name, entitlement] of Object.entries(ENTITLEMENTS))
      for (const arms of ['host_controls', 'role_arms'] as const)
        test(`${kind} / ${name} / ${arms} -> control_first (no re-read anchor)`, () => {
          assert.deepEqual(armOrderOf(effectOf(kind), entitlement, probe, arms), UNANCHORED)
        })
})

describe('Gap 2A Blocker 2: only an owner canary keeps the typed delta either_side', () => {
  const round = { mintId: 'm', baseline, write: probe, readback: arm('readback') }
  const delta = effectOf('typed_state_delta', { rounds: [round] })

  test('owner_canary_veto is the sole either_side order', () => {
    for (const arms of ['host_controls', 'role_arms'] as const)
      assert.deepEqual(armOrderOf(delta, ENTITLEMENTS.owner_canary_veto!, probe, arms), {
        kind: 'either_side',
      })
  })

  test('standalone fails closed to control_first, anchored on the round baseline for host controls', () => {
    assert.deepEqual(armOrderOf(delta, ENTITLEMENTS.standalone!, probe, 'host_controls'), {
      kind: 'control_first',
      reRead: { baseline, reRead: baseline },
    })
    assert.deepEqual(armOrderOf(delta, ENTITLEMENTS.standalone!, probe, 'role_arms'), UNANCHORED)
    const unbound = effectOf('typed_state_delta', { rounds: [] })
    assert.deepEqual(
      armOrderOf(unbound, ENTITLEMENTS.standalone!, probe, 'host_controls'),
      UNANCHORED,
    )
  })

  test('every non-cross-tenant custody and a cast custody kind are control_first', () => {
    for (const name of ['credential_custody', 'outranked_peer_denied'])
      assert.equal(
        armOrderOf(delta, ENTITLEMENTS[name]!, probe, 'host_controls').kind,
        'control_first',
      )
    const cast = { ...victim('standalone'), canaryCustody: { kind: 'either_side' } }
    const order = armOrderOf(
      delta,
      cast as unknown as ActorEntitlement<BoundaryDimension>,
      probe,
      'role_arms',
    )
    assert.deepEqual(order, UNANCHORED)
  })
})

interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: CausalProofRequest
    readonly expected: {
      readonly confirmed: boolean
      readonly rejectCode?: CausalRejectCode
      readonly reason?: string
    }
  }[]
}

function replayCorpusPins(caseId: string): void {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${caseId}.json`, import.meta.url), 'utf8'),
  ) as CorpusCase
  describe(`control order corpus pins (${caseId})`, () => {
    const kernel = createKernel()
    test('the case is a rejecting FP pin with a confirming clean twin', () => {
      assert.equal(corpus.id, caseId)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp' && p.expected.confirmed))
      assert.ok(corpus.causalSealerPins.some(p => p.side === 'fp' && !p.expected.confirmed))
    })
    for (const pin of corpus.causalSealerPins)
      test(`${pin.side} ${pin.id}`, () => {
        const r = kernel.evaluateCausalProof(pin.request)
        assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
        if (r.ok || pin.expected.confirmed) return
        assert.equal(r.rejectCode, pin.expected.rejectCode)
        const u = r.unsat
        const why =
          'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive')
            ? u.reason
            : String(u.code)
        assert.equal(why, pin.expected.reason, JSON.stringify(u))
      })
  })
}

replayCorpusPins('r305-gap4a-count-dose-control-after-probe-fp')
replayCorpusPins('r305-gap2a-b2-standalone-canaryless-control-after-probe-fp')
