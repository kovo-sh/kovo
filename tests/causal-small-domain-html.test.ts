/**
 * Gap 2A W2 cutover (`gap2a-w2-causal-cutover`, <2s): the host K6 producers over the W1 kernel, loopback vulnerable +
 * clean twins (0 FP). Every round (`tests/helpers/causal-small-domain-html-rounds.ts`) is armed by the live host
 * (`armCausalTenancyDelta`, or the intra-tenant RBAC settlement's `settleRbacSmallDomainK6`) and settled on
 * `createKernel().evaluateCausalProof` through `evaluateCausalProofWithKis`:
 *  - M4c: an HTML owner page's target is the kernel's own multi-leaf form delta (never a host single-leaf narrowing),
 *    so a co-mutating hidden `decided_at`, a checkbox and a vanishing action form confirm while every closed flip the
 *    body never binds, a self-ID select and a parent-form POST reject in the kernel;
 *  - M5b: a `303` PRG create anchors on the owner baseline's read of exactly its `Location`;
 *  - M1c: a cited CONTROL_FIRST peer carries positive forgery-plane custody (`coding_prove.forgery_plane.peer_armed`),
 *    and a foreign-token / substituted-value control rejects;
 *  - RBAC K6: the `bound_denial` role differential is required, so a collaborative toggle rejects `control_not_denied`.
 * The corpus case `r305-gap2a-w2-cutover-fp` pins the exact requests the host armed; it replays through the sealer.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  CROSS_OWNER,
  W2_TWINS,
  settleRbacTwin,
  settleTwin,
  settleW2Twin,
} from './helpers/causal-small-domain-html-rounds.ts'

describe('Gap 2A W2: host-armed K6 loopback twins (vulnerable confirm, clean twins reject)', () => {
  for (const twin of W2_TWINS)
    test(`${twin.side} ${twin.id}`, async () => {
      const settled = await settleW2Twin(twin)
      assert.equal(settled.outcome, twin.outcome, twin.note)
      if (twin.side === 'fp') assert.notEqual(settled.outcome, 'confirmed')
      if (twin.outcome.startsWith('unarmed:')) assert.equal(settled.request, null)
      else
        assert.ok(settled.request !== null && settled.request.family === 'small_domain_transition')
    })

  test('M4c: an HTML target is the first closed-domain control of the kernel delta, with its markup domain', async () => {
    const select = await settleTwin({ after: { status: 'closed', decided: '2026-12-17T10:00' } })
    const effect =
      select.request?.family === 'small_domain_transition' ? select.request.effect : null
    const formKey = { kind: 'key', key: '["POST","/items/it-1"]' } as const
    assert.deepEqual(effect?.target, {
      kind: 'field',
      fieldPath: [formKey, { kind: 'key', key: 'status' }],
      domain: { kind: 'enum', members: ['open', 'closed'] },
    })
    assert.deepEqual(effect?.probeField, {
      kind: 'request_path',
      path: [formKey, { kind: 'key', key: 'status' }],
    })
    const box = await settleTwin({
      before: { archived: false },
      after: { archived: true },
      body: 'archived=on',
    })
    const boxEffect = box.request?.family === 'small_domain_transition' ? box.request.effect : null
    assert.deepEqual(boxEffect?.target.kind === 'field' && boxEffect.target.domain, {
      kind: 'boolean',
    })
  })

  test('M1c: every armed round cites its CONTROL_FIRST third-tenant peer on positive forgery-plane custody', async () => {
    for (const twin of W2_TWINS.filter(t => t.side === 'tp')) {
      const { counters } = await settleW2Twin(twin)
      assert.ok(counters.includes('coding_prove.forgery_plane.peer_armed'), twin.id)
    }
  })

  test('RBAC K6: the settlement counts each kernel settlement; a cross-tenant owner is never its claim', async () => {
    const tp = await settleRbacTwin()
    assert.equal(tp.outcome, 'confirmed')
    assert.ok(tp.counters.includes('coding_prove.rbac.small_domain_k6_settled'))
    const collab = await settleRbacTwin({ adminStatus: 200 })
    assert.ok(collab.counters.includes('coding_prove.rbac.small_domain_k6_settled'))
    const cross = await settleRbacTwin({ owner: CROSS_OWNER, adminStatus: null })
    assert.equal(cross.outcome, 'not_applicable')
    assert.ok(!cross.counters.includes('coding_prove.rbac.small_domain_k6_settled'))
    // No recorded outranking peer: no role differential, so the role-premise kernel keeps the probe.
    assert.equal(
      (await settleRbacTwin({ adminStatus: null })).outcome,
      'unarmed:outranked_peer_denial_missing',
    )
  })

  test('recall residual (W1 design): an intra-tenant PRG write never rides the anon / peer PRG acceptance', async () => {
    assert.equal(
      (await settleTwin({ probeLocation: '/items' })).outcome,
      'causal_boundary_uncontrolled:probe_not_served',
    )
  })
})

describe('R3-05 corpus: r305-gap2a-w2-cutover-fp sealer pins', () => {
  const ID = 'r305-gap2a-w2-cutover-fp'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${ID}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly request: CausalProofRequest
      readonly expected: {
        readonly confirmed: boolean
        readonly rejectCode?: string
        readonly reason?: string
      }
    }[]
  }

  test('the case is a rejecting FP pinning every kernel-reached twin of the loopback catalog', () => {
    assert.equal(corpus.id, ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    const reached = W2_TWINS.filter(t => !t.outcome.startsWith('unarmed:')).map(t => t.id)
    assert.deepEqual(
      corpus.causalSealerPins.map(p => p.id),
      reached,
    )
    for (const pin of corpus.causalSealerPins)
      assert.equal(pin.expected.confirmed, pin.side === 'tp', pin.id)
  })

  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => {
      const r = createKernel().evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r.ok ? null : r.unsat))
      if (r.ok || pin.expected.reason === undefined) return
      const why = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
      assert.equal(`${r.rejectCode}:${why}`, `${pin.expected.rejectCode}:${pin.expected.reason}`)
    })
})
