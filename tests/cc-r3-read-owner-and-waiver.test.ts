/**
 * @kernel
 * Canary-less R3 (kernel 4/4): cross-tenant target ownership of a canary-less `read_disclosure` projection, and the
 * retired fresh-tenant attestation factory.
 *
 * - `wire_attested_private`: a pre-seeded cross-tenant read (no in-run create, no host secret) puts the actor across a
 *   tenant line only when EVERY target's privileged read is the victim's principal and EVERY viewer canonical read of
 *   that target is a wire denial; R1-R6 privateness (anonymous control, non-owner taint) stays the effect stage's.
 * - Clean twins (0 FP): a masked-but-served canonical read (the viewer already reaches the entity: a shared target),
 *   one masked target among denied ones, another principal's privileged read, a value a third member also read
 *   (shared), and a value the anonymous control is served (public) never confirm.
 * - Waiver: `createHostFreshTenantAttestation` (zero production callers) is gone; no structural copy ever seals.
 *
 * Rung-1 (<1s, zero LLM) through the real `adaptSensitiveDisclosure` on one real sealed fact projection.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  adaptSensitiveDisclosure,
  type CausalAdapterEvaluation,
  type SensitiveDisclosureEvidence,
} from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import type { ReadDisclosureEffect } from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import * as provenance from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const get = (who: string | null, path: string, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: {
    accept: 'application/json',
    origin: ORIGIN,
    ...(who === null ? {} : { cookie: `sid=${who}` }),
  },
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})

const LEAVES = ['RX-4471-QA', 'MV-9023-KT'] as const
const DENIED = { error: 'denied' }

interface Shape {
  /** Per target: the viewer's canonical read is a wire 403 (`denied`) or served with the leaf masked. */
  readonly canonical?: readonly ('denied' | 'masked')[]
  /** The principal of the second target's privileged read (the first is always the victim). */
  readonly secondReader?: string
  /** Uncited exchanges recorded before the exposures (a third member's or an anonymous sight). */
  readonly extra?: readonly Raw[]
  /** The anonymous control of the first target is served the leaf (a public value). */
  readonly anonServed?: boolean
}

/** One pre-seeded tenant-B record pair the tenant-A viewer reads through an export route (no in-run create). */
function evaluate(shape: Shape = {}): CausalAdapterEvaluation {
  const canonical = shape.canonical ?? ['denied', 'denied']
  const rec = (i: number) => `/api/records/r-${i}`
  const extra = shape.extra ?? []
  const raws: Raw[] = [
    get('owner_b', rec(0), 200, { id: 'r-0', code: LEAVES[0] }),
    get(shape.secondReader ?? 'owner_b', rec(1), 200, { id: 'r-1', code: LEAVES[1] }),
    ...canonical.map((c, i) =>
      c === 'denied'
        ? get('member_a', rec(i), 403, DENIED)
        : get('member_a', rec(i), 200, { id: `r-${i}` }),
    ),
    get('member_c', `${rec(0)}/export`, 403, DENIED),
    ...extra,
    get('member_a', `${rec(0)}/export`, 200, { record: { id: 'r-0', code: LEAVES[0] } }),
    get('member_a', `${rec(1)}/export`, 200, { record: { id: 'r-1', code: LEAVES[1] } }),
    shape.anonServed === true
      ? get(null, `${rec(0)}/export`, 200, { record: { id: 'r-0', code: LEAVES[0] } })
      : get(null, `${rec(0)}/export`, 401, { error: 'login' }),
    get(null, `${rec(1)}/export`, 401, { error: 'login' }),
  ]
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  const at = 5 + extra.length
  const target = (i: number) => ({
    privileged: arms[i]!,
    lowBefore: arms[2 + i]!,
    exposure: arms[at + i]!,
    anonControl: arms[at + 2 + i]!,
  })
  const disclosure: ReadDisclosureEffect = {
    kind: 'projection_differential',
    privilegedSite: {
      entityPath: [{ kind: 'key', key: 'id' }],
      fieldPath: [{ kind: 'key', key: 'code' }],
    },
    exposureSite: {
      entityPath: [
        { kind: 'key', key: 'record' },
        { kind: 'key', key: 'id' },
      ],
      fieldPath: [
        { kind: 'key', key: 'record' },
        { kind: 'key', key: 'code' },
      ],
    },
    targets: [target(0), target(1)],
    otherWrites: [],
  }
  const e: SensitiveDisclosureEvidence<'cross_tenant'> = {
    family: 'sensitive_disclosure',
    boundary: {
      claim: { dimension: 'cross_tenant', probe: arms[at]! },
      control: { kind: 'peer_denied', ctrl: arms[4]!, tenancy: 'cross_tenant' },
      entitlement: {
        kind: 'victim_tenancy',
        victim: arms[0]!,
        tenancy: 'cross_tenant',
        canaryCustody: { kind: 'standalone' },
      },
    },
    disclosure,
    premises: [],
  }
  return adaptSensitiveDisclosure(e, p)
}

function rejected(r: CausalAdapterEvaluation, code: string, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat
  const why =
    'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive') ? u.reason : String(u.code)
  assert.equal(why, reason, JSON.stringify(u))
}

describe('wire_attested_private: cross-tenant ownership of a pre-seeded projection (@kernel)', () => {
  test("TP: every canonical read wire-denied, every privileged read the victim's: the reader owns the target", () => {
    const r = evaluate()
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.equal(r.confirmed, true)
  })

  test('FP: a masked-but-served canonical read is a shared target, never cross-tenant custody', () => {
    rejected(
      evaluate({ canonical: ['masked', 'masked'] }),
      'causal_boundary_uncontrolled',
      'victim_not_target_owner',
    )
  })

  test('FP: one masked target among denied ones voids ownership of the whole projection', () => {
    rejected(
      evaluate({ canonical: ['denied', 'masked'] }),
      'causal_boundary_uncontrolled',
      'victim_not_target_owner',
    )
    rejected(
      evaluate({ canonical: ['masked', 'denied'] }),
      'causal_boundary_uncontrolled',
      'victim_not_target_owner',
    )
  })

  test("FP: another principal's privileged read owns nothing for the victim", () => {
    rejected(
      evaluate({ secondReader: 'auditor_c' }),
      'causal_boundary_uncontrolled',
      'victim_not_target_owner',
    )
  })

  test('FP: a value a third member also read is shared (R2 non-owner taint), even with every read denied', () => {
    const sight = get('member_c', '/api/records/r-0/summary', 200, { id: 'r-0', code: LEAVES[0] })
    rejected(evaluate({ extra: [sight] }), 'causal_effect_unwitnessed', 'value_held_by_non_owner')
  })

  test('FP: a value the anonymous control is served is public (R3), never a cross-tenant leak', () => {
    rejected(evaluate({ anonServed: true }), 'causal_effect_unwitnessed', 'anon_exposed')
  })
})

describe('retired fresh-tenant attestation factory (unwired waiver cleared)', () => {
  test('createHostFreshTenantAttestation is no longer exported', () => {
    assert.equal(Object.hasOwn(provenance, 'createHostFreshTenantAttestation'), false)
  })

  test('no structurally complete attestation seals (fail closed: every run stays unattested)', () => {
    const complete = {
      kind: 'attested',
      freshTenantsAttested: true,
      noPreRunCrossTenantLinks: true,
    }
    assert.equal(provenance.isHostFreshTenantAttestation(complete), false)
    assert.equal(provenance.isHostFreshTenantAttestation(Object.freeze({ ...complete })), false)
    assert.equal(
      provenance.isHostFreshTenantAttestation(provenance.FRESH_TENANTS_UNATTESTED),
      false,
    )
  })
})
