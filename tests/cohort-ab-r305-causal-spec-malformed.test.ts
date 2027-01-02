/**
 * @kernel
 * Cohort AB `causal_spec_malformed` retries. The recorded capsule found for that scan is an anonymous create round with no
 * sibling guard: `arm_uncited`, covered by `tests/run1-p0-causal-spec-arm-uncited.test.ts`. This file covers the
 * authz bridge's other spec defects: each fails closed under its own reason, and the host relays that reason in the hint
 * of the first rejection. `planted_row_unnamed` and `effect_unwindowed` are reachable through the facade and pinned in
 * `tests/parity/corpus/cohort-ab-r305-causal-spec-malformed-fp.json`; the sealer builds no request with the other four, so
 * they are driven on the bridge itself.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { citeDelta } from '../src/server/kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import {
  sealLedger,
  settleCausalAuthz,
  type AuthzCausalInput,
  type AuthzCausalSettlement,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CrossTenantDeltaRequest,
} from '../src/server/kernel/index.ts'
import { causalMissRejection } from '../src/server/verify/coding-prove/causal/producer-kit.ts'

const kernel = createKernel()

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const pinsOf = (id: string): readonly Pin[] =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
    .causalSealerPins
const PINS = pinsOf('cohort-ab-r305-causal-spec-malformed-fp')

/** The refusal names `reason`, and the host's rejection hint spells it with the worker's next move. */
function malformed(r: CausalProofFacadeResult | AuthzCausalSettlement, reason: string): void {
  assert.ok(!r.ok, `${reason}: a malformed spec never confirms`)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, 'causal_spec_malformed')
  assert.ok(!('cause' in r.unsat) && r.unsat.kind === 'primitive')
  assert.deepEqual(
    { primitive: r.unsat.primitive, reason: r.unsat.reason, nextMove: r.unsat.nextMove },
    { primitive: 'spec', reason, nextMove: 'cite_projected_arms' },
  )
  assert.equal(
    causalMissRejection('/api/documents/:id', r).hint,
    `causal causal_spec_malformed (primitive:${reason}); next move: cite_projected_arms`,
  )
}

describe('facade: recorded pins', () => {
  test('the corpus holds both sides and both facade-reachable reasons', () => {
    assert.deepEqual(new Set(PINS.map(p => p.side)), new Set(['tp', 'fp']))
    assert.deepEqual(
      new Set(PINS.flatMap(p => p.expected.reason ?? [])),
      new Set(['planted_row_unnamed', 'effect_unwindowed']),
    )
  })

  for (const pin of PINS)
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      if (pin.side === 'tp') {
        assert.ok(r.ok, JSON.stringify(r))
        return
      }
      assert.ok(pin.expected.reason)
      malformed(r, pin.expected.reason)
    })

  test('clean twin: the same well-formed round, its probe refused, rejects on evidence and not on its spec', () => {
    const request = plantedRequest()
    const ledger = request.ledger.map(x =>
      x.exchangeId === request.probe
        ? { ...x, status: 403, responseBody: '{"error":"denied"}' }
        : x,
    )
    const r = kernel.evaluateCausalProof({ ...request, ledger })
    assert.ok(!r.ok)
    assert.notEqual(r.rejectCode, 'causal_spec_malformed')
  })
})

function plantedRequest(): CrossTenantDeltaRequest {
  const request = PINS.find(p => p.id === 'planted-row-named-tp')?.request
  assert.ok(request?.family === 'tenancy_canary' && request.dbRowDiff === undefined)
  return request
}

type CrossTenantInput = Extract<AuthzCausalInput, { readonly dimension: 'cross_tenant' }>

/** The confirming round as the bridge's own input, on one sealed projection. */
function bridgeRound() {
  const req = plantedRequest()
  const sealed = sealLedger(req.ledger)
  assert.ok(sealed)
  const { p, arms } = sealed
  assert.ok(req.anchor.kind === 'planted_row')
  const effect = citeDelta(req, arms, { kind: 'host_planted', pk: req.anchor.row.pk })
  const [probe, ctrl, anon] = [req.probe, req.outsider.exchangeId, req.anon].map(id => arms.get(id))
  assert.ok(effect && probe && ctrl && anon)
  const input: CrossTenantInput = {
    dimension: 'cross_tenant',
    family: 'tenancy_canary',
    probe,
    effect,
    premises: [],
    ledger: [...arms.values()],
    outsider: { kind: 'peer_denied', ctrl, tenancy: req.outsider.tenancy },
    anon,
    victimTenancy: req.victimTenancy,
    anchor: req.anchor,
    canaryCustody: req.canaryCustody,
  }
  return { p, input }
}

describe('bridge: spec defects the sealer never builds', () => {
  const { p, input } = bridgeRound()
  const foreign = bridgeRound().input

  test('TP: the round every case below breaks in one place confirms', () => {
    const r = settleCausalAuthz(input, p)
    assert.ok(r.ok, JSON.stringify(r))
  })

  const cases: readonly (readonly [string, string, AuthzCausalInput])[] = [
    [
      'a family cast onto the other dimension',
      'family_dimension_mismatch',
      { ...input, family: 'intra_tenant_rbac' as unknown as 'tenancy_canary' },
    ],
    [
      'a host-planted entity under an owner-readback anchor',
      'entity_origin_mismatch',
      { ...input, anchor: { kind: 'owner_readback' } },
    ],
    [
      'an anonymous control another projection sealed',
      'arm_foreign',
      { ...input, anon: foreign.anon },
    ],
    [
      'a ledger arm another projection sealed',
      'arm_foreign',
      { ...input, ledger: [...input.ledger.slice(1), foreign.ledger[0]!] },
    ],
    [
      'a ledger that omits a named arm',
      'ledger_incomplete',
      { ...input, ledger: input.ledger.filter(a => a !== input.anon) },
    ],
  ]
  for (const [name, reason, broken] of cases)
    test(`FP ${name}: ${reason}`, () => malformed(settleCausalAuthz(broken, p), reason))
})
