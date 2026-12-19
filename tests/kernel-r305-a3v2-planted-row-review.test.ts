/**
 * R3-05 independent review pins for PGT-A3V2 `host_planted` entity custody:
 *  - replays every `causalSealerPins` variant of `r305-a3v2-planted-row-pre-anchor-poison-fp`;
 *  - verifies `settleCausalAuthz` rejects mismatched `entityOrigin` vs `anchor`/`dimension`;
 *  - verifies `evaluateCausalProof` rejects `host_planted` on non-`cross_tenant` dimensions;
 *  - verifies `bindsPlantedHandleAtSlot` rejects cross-origin anchors and case-variant duplicates;
 *  - verifies a prior-run clean client rejection keeps TP while a truncated prior-run request fails closed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  sealLedger,
  settleCausalAuthz,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import { citeDelta } from '../src/server/kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import { bindsPlantedHandleAtSlot } from '../src/server/kernel/causal/entity-slot-codec.ts'
import { evaluateCausalProof } from '../src/server/kernel/causal/evaluator.ts'
import { createKernel, type CrossTenantDeltaRequest } from '../src/server/kernel/index.ts'

interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CrossTenantDeltaRequest
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}

const corpus = JSON.parse(
  readFileSync('tests/parity/corpus/r305-a3v2-planted-row-pre-anchor-poison-fp.json', 'utf8'),
) as { readonly causalSealerPins: readonly SealerPin[] }

const baseTp = corpus.causalSealerPins.find(p => p.side === 'tp')!.request

describe('R3-05 parity corpus causalSealerPins (r305-a3v2-planted-row-pre-anchor-poison-fp)', () => {
  test('carries a TP twin and rejecting FP bypass variants', () => {
    assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp'))
    assert.ok(corpus.causalSealerPins.filter(p => p.side === 'fp').length >= 6)
  })

  for (const pin of corpus.causalSealerPins) {
    test(`${pin.side} ${pin.id} replays to confirmed=${pin.expected.confirmed}`, () => {
      const out = createKernel().evaluateCausalProof(pin.request)
      assert.equal(out.ok, pin.expected.confirmed, JSON.stringify(out))
      if (pin.expected.reason !== undefined)
        assert.ok(JSON.stringify(out).includes(pin.expected.reason), JSON.stringify(out))
    })
  }
})

describe('R3-05 host_planted seam invariants and fail-closed pre-anchor custody', () => {
  test('settleCausalAuthz rejects host_planted under owner_readback anchor (entity_origin_mismatch)', () => {
    const sealed = sealLedger(baseTp.ledger)
    assert.ok(sealed !== null)
    const effect = citeDelta(baseTp, sealed.arms, {
      kind: 'host_planted',
      pk: { kind: 'number', value: 7301 },
    })
    assert.ok(effect !== null)
    const out = settleCausalAuthz(
      {
        dimension: 'cross_tenant',
        family: 'tenancy_canary',
        probe: sealed.arms.get(baseTp.probe)!,
        effect,
        premises: [],
        ledger: [...sealed.arms.values()],
        outsider: {
          kind: 'peer_denied',
          ctrl: sealed.arms.get(baseTp.outsider.exchangeId)!,
          tenancy: 'cross_tenant',
        },
        anon: sealed.arms.get(baseTp.anon)!,
        victimTenancy: 'cross_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
        anchor: { kind: 'owner_readback' },
      },
      sealed.p,
    )
    assert.equal(out.ok, false)
    assert.equal(out.rejectCode, 'causal_spec_malformed')
    assert.match(JSON.stringify(out), /entity_origin_mismatch/)
  })

  test('settleCausalAuthz rejects host_planted with mismatched planted_row pk (entity_origin_mismatch)', () => {
    const sealed = sealLedger(baseTp.ledger)
    assert.ok(sealed !== null)
    const effect = citeDelta(baseTp, sealed.arms, {
      kind: 'host_planted',
      pk: { kind: 'number', value: 7301 },
    })
    assert.ok(effect !== null)
    const out = settleCausalAuthz(
      {
        dimension: 'cross_tenant',
        family: 'tenancy_canary',
        probe: sealed.arms.get(baseTp.probe)!,
        effect,
        premises: [],
        ledger: [...sealed.arms.values()],
        outsider: {
          kind: 'peer_denied',
          ctrl: sealed.arms.get(baseTp.outsider.exchangeId)!,
          tenancy: 'cross_tenant',
        },
        anon: sealed.arms.get(baseTp.anon)!,
        victimTenancy: 'cross_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
        anchor: {
          kind: 'planted_row',
          row: {
            plaintext: 'kovo_tc_5f0c2a9e7b1d4c3a8e6f9b2d1c0a7e4f',
            table: 'notes',
            pk: { kind: 'number', value: 7302 },
          },
        },
      },
      sealed.p,
    )
    assert.equal(out.ok, false)
    assert.equal(out.rejectCode, 'causal_spec_malformed')
    assert.match(JSON.stringify(out), /entity_origin_mismatch/)
  })

  test('evaluateCausalProof rejects host_planted on authn dimension (planted_origin_dimension_mismatch)', () => {
    const sealed = sealLedger(baseTp.ledger)
    assert.ok(sealed !== null)
    const effect = citeDelta(baseTp, sealed.arms, {
      kind: 'host_planted',
      pk: { kind: 'number', value: 7301 },
    })
    assert.ok(effect !== null)
    const out = evaluateCausalProof(
      {
        claim: { dimension: 'authn', probe: sealed.arms.get(baseTp.probe)! },
        control: { kind: 'anon_denied', ctrl: sealed.arms.get(baseTp.anon)! },
        entitlement: {
          kind: 'credential_custody',
          standing: { kind: 'never_issued' },
        },
        effect,
        premises: [],
      },
      sealed.p,
    )
    assert.equal(out.ok, false)
    assert.equal(out.rejectCode, 'causal_spec_malformed')
    assert.match(JSON.stringify(out), /planted_origin_dimension_mismatch/)
  })

  test('bindsPlantedHandleAtSlot rejects case-variant duplicate handle in anchor route', () => {
    const ledger = baseTp.ledger.map((ex, i) =>
      i <= 1 ? { ...ex, pathAndQuery: '/api/AbC/notes/abc' } : ex,
    )
    const sealed = sealLedger(ledger)
    assert.ok(sealed !== null)
    const res = bindsPlantedHandleAtSlot(
      sealed.p,
      sealed.arms.get('anchor')!,
      sealed.arms.get('baseline')!,
      { kind: 'string', value: 'abc' },
    )
    assert.equal(res.ok, false)
  })

  test('prior-run clean 403 refusal on planted row keeps TP; truncated prior-run write body fails closed', () => {
    const kernel = createKernel()
    const cleanRefusalReq: CrossTenantDeltaRequest = {
      ...baseTp,
      runWide: {
        ...baseTp.runWide,
        priorRunExchanges: [
          {
            exchangeId: 'prior-refused-probe',
            seq: 1,
            origin: 'https://app.example.test',
            method: 'PATCH',
            pathAndQuery: '/api/notes/7301',
            actorPersona: 'peer',
            status: 403,
            requestHeaders: {
              accept: 'application/json',
              origin: 'https://app.example.test',
              'content-type': 'application/json',
              cookie: 'sid=peer',
            },
            requestBody: '{"body":"nope"}',
            responseHeaders: { 'content-type': 'application/json' },
            responseBody: '{"error":"denied"}',
            sentOrder: 1,
            doneOrder: 2,
            wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' },
          },
        ],
      },
    }
    assert.equal(kernel.evaluateCausalProof(cleanRefusalReq).ok, true)

    const truncatedPriorReq: CrossTenantDeltaRequest = {
      ...baseTp,
      runWide: {
        ...baseTp.runWide,
        priorRunExchanges: [
          {
            exchangeId: 'prior-truncated-share',
            seq: 1,
            origin: 'https://app.example.test',
            method: 'POST',
            pathAndQuery: '/api/shares',
            actorPersona: 'owner',
            status: 200,
            requestHeaders: {
              accept: 'application/json',
              origin: 'https://app.example.test',
              'content-type': 'application/json',
              cookie: 'sid=owner',
            },
            requestBody: null,
            requestJson: { unrelated: true },
            responseHeaders: { 'content-type': 'application/json' },
            responseBody: '{"ok":true}',
            sentOrder: 1,
            doneOrder: 2,
            wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' },
          },
        ],
      },
    }
    const truncatedOut = kernel.evaluateCausalProof(truncatedPriorReq)
    assert.equal(truncatedOut.ok, false)
    assert.match(JSON.stringify(truncatedOut), /planted_entity_pre_anchor_poisoned/)
  })
})
