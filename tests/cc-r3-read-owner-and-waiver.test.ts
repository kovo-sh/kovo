/**
 * @kernel
 * Canary-less R3 (kernel 4/4): cross-tenant target ownership of a canary-less `read_disclosure` projection, and the
 * retired fresh-tenant attestation factory.
 *
 * - R3-05 fix-forward (P0 0219dcce916b): a canary-less `projection_differential` never carries victim target ownership.
 *   A wire denial of the viewer's canonical read never attests which tenant owns the entity: a pre-run grantee is
 *   denied the owner route yet entitled through a grantee route, and a cross-tenant partner persona with delegated
 *   read may read the VIEWER's own-tenant records. Every shape rejects `victim_not_target_owner`; only an in-run plant
 *   (`secret_mint`) or create owns a target (corpus pin `r305-cc-r3-k4-read-owner-grantee-0219dcce916b-fp`).
 * - Waiver: `createHostFreshTenantAttestation` (zero production callers) is gone; no structural copy ever seals.
 *
 * Rung-1 (<1s, zero LLM) through the real `adaptSensitiveDisclosure` on one real sealed fact projection and the
 * id-addressed `createKernel().evaluateCausalProof` facade.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  adaptSensitiveDisclosure,
  type CausalAdapterEvaluation,
  type SensitiveDisclosureEvidence,
} from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import type { ReadDisclosureEffect } from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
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

const NOT_OWNER = ['causal_boundary_uncontrolled', 'victim_not_target_owner'] as const

describe('canary-less projection: a wire-denied canonical read never attests cross-tenant ownership (@kernel)', () => {
  test('FP (R3-05 bypass): a pre-run grantee denied the owner route but served the grantee route owns nothing', () => {
    // Every canonical read is a wire 403 and every privileged read is the owner's: the denial is route-scoped, the
    // grant is not, so the viewer may be entitled to the entity and no tenant line is crossed.
    rejected(evaluate(), ...NOT_OWNER)
  })

  test('FP: masked, mixed, foreign-reader, shared and public shapes all lack victim ownership', () => {
    const sight = get('member_c', '/api/records/r-0/summary', 200, { id: 'r-0', code: LEAVES[0] })
    for (const shape of [
      { canonical: ['masked', 'masked'] },
      { canonical: ['denied', 'masked'] },
      { canonical: ['masked', 'denied'] },
      { secondReader: 'auditor_c' },
      { extra: [sight] },
      { anonServed: true },
    ] satisfies Shape[])
      rejected(evaluate(shape), ...NOT_OWNER)
  })
})

for (const CASE of [
  'r305-cc-r3-k4-read-owner-grantee-0219dcce916b-fp',
  // Independent-review near-miss: an in-run owner field update of a pre-run shared record is no create or plant.
  'r305-cc-r3-k4-read-owner-victim-field-update-fp',
])
  describe(`corpus pin ${CASE} (id-addressed facade)`, () => {
    const corpus = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
    ) as {
      readonly id: string
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly covers: { readonly files: readonly string[] }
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
    const kernel = createKernel()

    test('the case is a rejecting FP pin covering the ownership helper and its stage', () => {
      assert.equal(corpus.id, CASE)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      for (const f of [
        'src/server/kernel/causal/evaluator-helpers.ts',
        'src/server/kernel/causal/evaluator.ts',
      ])
        assert.ok(corpus.covers.files.includes(f), f)
      assert.ok(corpus.causalSealerPins.some(p => p.side === 'fp'))
      assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp'))
    })

    for (const pin of corpus.causalSealerPins)
      test(`${pin.side} ${pin.id}`, () => {
        const r = kernel.evaluateCausalProof(pin.request)
        assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
        if (r.ok) return
        assert.equal(r.rejectCode, pin.expected.rejectCode, JSON.stringify(r))
        const u = r.unsat
        assert.equal('cause' in u ? u.cause.kind : u.reason, pin.expected.reason, JSON.stringify(u))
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
