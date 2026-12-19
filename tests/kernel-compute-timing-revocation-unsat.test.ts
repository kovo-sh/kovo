/**
 * C85-W1-K3C (@kernel): `compute_expr` and `timing_dose` carry the typed `ObligationUnsat` from
 * `evaluateObligationTree` onto a reject that an unmet host-order obligation decided (both relayed by
 * `non-authz-dispatch` as `obligationUnsat`), and export their control specs frozen end to end. Verdict-neutral:
 * `confirmed`, the reject code and the witness are unchanged; `unsat` is present only on those rejects.
 *
 * `identity_binding` and `temporal_revocation` carry NO `unsat` and export no control spec (post-merge P0s
 * pmr-1574986ad0b0 / pmr-7a183445ee19): their settlements rebuild the reject (`rejectedSettlement`,
 * `UniversalImpactVerdict`) and dropped the field, so it was hollow wiring. A settlement that relays it must re-add it
 * together with its reader.
 * Rejecting FP pin: `tests/parity/corpus/r305-c85-w1-k3c-unsat-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  buildEvidenceFactGraph,
  evaluateIdentityBindingOracle,
  type IdentityBindingClaim,
  type MintedCanaryInput,
  type RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import {
  COMPUTE_EXPR_BEFORE,
  evaluateComputeExprOracle,
  type ComputeExprInput,
  type ComputeExprStoredInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import * as identityBindingModule from '../src/server/kernel/oracles/identity-binding.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import * as temporalRevocationModule from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  evaluateTimingDose,
  TIMING_DOSE_BEFORE,
  type TimingDoseInput,
} from '../src/server/kernel/oracles/timing-dose.ts'
import { evaluateUniversalImpact } from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const readCorpus = (id: string): Record<string, unknown> =>
  JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${id}.json`), 'utf8'))
const clone = <T>(v: T): T => structuredClone(v)

/** Every node, child list and leaf of a spec is frozen (an importer can never re-point an arm or a code). */
function assertDeepFrozen(v: unknown, path = 'spec'): void {
  if (v === null || typeof v !== 'object') return
  assert.ok(Object.isFrozen(v), `${path} is frozen`)
  for (const [k, x] of Object.entries(v)) assertDeepFrozen(x, `${path}.${k}`)
}
const NEXT_MOVE: Readonly<Record<string, string>> = {
  arm_unsealed: 'cite_sealed_arm',
  not_before: 'sequence_arms',
  intruder: 'quiesce_window',
}
/** The typed UNSAT shape: frozen, cause and move correlated, and the code is the core's first entry. */
function assertUnsat(u: unknown, code: string, cause: string): void {
  assert.ok(u && typeof u === 'object', 'unsat attached')
  const d = u as {
    ok: boolean
    code: string
    cause: { kind: string }
    core: readonly string[]
    nextMove: string
    citations: { exchangeIds: readonly string[]; role: string }
  }
  assert.equal(d.ok, false)
  assert.equal(d.code, code)
  assert.equal(d.cause.kind, cause)
  assert.equal(d.core[0], code)
  assert.equal(d.citations.role, cause === 'intruder' ? 'intervening' : 'obligation_arm')
  assert.equal(d.nextMove, NEXT_MOVE[cause])
  assert.ok(Object.isFrozen(d) && Object.isFrozen(d.core) && Object.isFrozen(d.citations))
}

describe('C85-W1-K3C frozen control specs (@kernel)', () => {
  it('the compute_expr and timing_dose specs are frozen end to end', () => {
    assertDeepFrozen(COMPUTE_EXPR_BEFORE, 'COMPUTE_EXPR_BEFORE')
    assertDeepFrozen(TIMING_DOSE_BEFORE, 'TIMING_DOSE_BEFORE')
  })

  it('identity_binding and temporal_revocation export no unread control spec', () => {
    const modules = {
      identityBindingModule,
      temporalRevocationModule,
    } as Readonly<Record<string, object>>
    const dead = [
      'IDENTITY_BINDING_BEFORE',
      'IDENTITY_BINDING_OUTSIDE',
      'REVOCATION_WINDOW_ORDER',
      'REVOCATION_EFFECT_ORDER',
      'REVOCATION_GRANT_ORDER',
    ]
    for (const [name, mod] of Object.entries(modules))
      for (const d of dead) assert.equal(d in mod, false, `${name} exports ${d}`)
  })
})

describe('C85-W1-K3C compute_expr carries the Before UNSAT (@kernel)', () => {
  const corpus = readCorpus('r305-c60-compute-expr-straddle-fp') as {
    kernelPins: {
      id: string
      input: ComputeExprInput | ComputeExprStoredInput
      expected: { reasonCode: string }
    }[]
  }
  const ORDER_CODES = new Set(['control_not_prior', 'order_violation'])

  for (const p of corpus.kernelPins) {
    it(`${p.id}: verdict unchanged, unsat exactly on order rejects`, () => {
      const v = evaluateComputeExprOracle(clone(p.input))
      assert.equal(v.reasonCode, p.expected.reasonCode)
      assert.equal('unsat' in v, ORDER_CODES.has(v.reasonCode), `${p.id}: unsat presence`)
      if (v.unsat) {
        assertUnsat(v.unsat, 'compute_expr_arm_not_before', v.unsat.cause.kind)
        assert.ok(
          v.unsat.citations.exchangeIds.includes(v.witnessExchangeId!),
          'the witness is a cited arm',
        )
      }
      assert.deepEqual(evaluateComputeExprOracle(clone(p.input)), v, 'deterministic')
    })
  }

  it('a control concurrent with challenge A cites the control and A with relation concurrent', () => {
    const twin = clone(
      corpus.kernelPins.find(p => p.id === 'c60-ce-same-exchange-clean-twin')!.input,
    ) as ComputeExprInput
    const ctl = twin.benignControl.exchange as { seq: number }
    ctl.seq = (twin.challengeA.exchange as { seq: number }).seq
    const v = evaluateComputeExprOracle(twin)
    assert.equal(v.reasonCode, 'control_not_prior')
    assertUnsat(v.unsat, 'compute_expr_arm_not_before', 'not_before')
    assert.deepEqual(v.unsat!.cause, { kind: 'not_before', relation: 'concurrent' })
    assert.deepEqual(v.unsat!.citations.exchangeIds, [
      twin.benignControl.exchange.exchangeId,
      twin.challengeA.exchange.exchangeId,
    ])
  })
})

describe('C85-W1-K3C timing_dose carries the trial send-order UNSAT (@kernel)', () => {
  const doc = readCorpus('r305-c60-timing-dose-straddle-fp') as {
    c13TimingPins: { side: string; input: TimingDoseInput }[]
  }
  const twin = doc.c13TimingPins.find(p => p.side === 'tp')!.input
  const withSeq = (i: number, seq: unknown): TimingDoseInput => ({
    ...twin,
    trials: twin.trials.map((t, k) => (k === i ? { ...t, seq: seq as number } : t)),
  })

  it('the clean twin confirms with no unsat', () => {
    const v = evaluateTimingDose(twin)
    assert.equal(v.confirmed, true)
    assert.equal('unsat' in v, false)
  })
  it('a duplicate seq: malformed input, unsat names the two concurrent trial arms', () => {
    const v = evaluateTimingDose(withSeq(1, twin.trials[0]!.seq))
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'timing_dose_malformed_input')
    assertUnsat(v.unsat, 'timing_dose_trial_not_before', 'not_before')
    assert.deepEqual(v.unsat!.cause, { kind: 'not_before', relation: 'concurrent' })
    assert.deepEqual([...v.unsat!.citations.exchangeIds].sort(), [
      'timing-dose:trial:0',
      'timing-dose:trial:1',
    ])
  })
  it('a negative seq is not after the ledger origin arm', () => {
    const v = evaluateTimingDose(withSeq(3, -7))
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'timing_dose_malformed_input')
    assertUnsat(v.unsat, 'timing_dose_trial_not_before', 'not_before')
    assert.deepEqual(v.unsat!.citations.exchangeIds, ['timing-dose:origin', 'timing-dose:trial:3'])
  })
  it('a malformed trial entry rejects without any obligation reading', () => {
    const bad = {
      ...twin,
      trials: twin.trials.map((t, k) => (k === 0 ? { ...t, doseSeconds: -1 } : t)),
    }
    const v = evaluateTimingDose(bad)
    assert.equal(v.reasonCode, 'timing_dose_malformed_input')
    assert.equal('unsat' in v, false)
  })
})

describe('C85-W1-K3C identity_binding order / window rejects carry no unsat (@kernel)', () => {
  const C = 'kovo_k3c_9f1d2e7a4b6c8d03'
  const VIC = 'u_victim_k3c'
  const TOKENS: Readonly<Record<string, string>> = {
    mallory: 'att-tok-k3c-3f9e1a7c5b2d',
    alice: 'vic-tok-k3c-8b4d2e6f0a1c',
  }
  type Order = readonly [sent: number, done: number]
  const ex = (
    id: string,
    seq: number,
    order: Order,
    persona: string,
    method: string,
    path: string,
    status: number,
    req: unknown,
    res: unknown,
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq,
    sentOrder: order[0],
    doneOrder: order[1],
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status,
    requestHeaders: { authorization: `Bearer ${TOKENS[persona]}` },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
  })
  const mint: MintedCanaryInput = {
    value: C,
    persona: 'alice',
    mintExchangeId: 'mint',
    mintSeq: 1,
    objectId: VIC,
  }
  const claim: IdentityBindingClaim = {
    canary: C,
    attackerPrincipal: 'mallory',
    victimPrincipal: 'alice',
    credentialOwner: 'mallory',
    bindingExchangeId: 'bind',
    selfReadExchangeId: 'read',
    victimIdentifiers: ['alice@corp.test'],
  }
  const transcript = (
    o: { mint?: Order; bind?: Order; read?: Order } = {},
  ): RawFactExchangeInput[] => [
    ex(
      'mint',
      1,
      o.mint ?? [1, 2],
      'alice',
      'PATCH',
      '/me',
      200,
      { bio: C },
      { id: VIC, email: 'alice@corp.test', bio: C },
    ),
    ex('pre', 2, [3, 4], 'mallory', 'GET', '/me', 200, undefined, {
      id: 'u_att_k3c',
      email: 'm@corp.test',
      bio: 'hi',
    }),
    ex(
      'bind',
      3,
      o.bind ?? [20, 21],
      'mallory',
      'GET',
      '/oauth/callback?state=st_8c1f02&code=cd_4a2e77',
      302,
      undefined,
      undefined,
    ),
    ex('read', 4, o.read ?? [22, 23], 'mallory', 'GET', '/me', 200, undefined, {
      id: VIC,
      email: 'alice@corp.test',
      bio: C,
    }),
  ]
  const run = (exchanges: readonly RawFactExchangeInput[]) =>
    evaluateIdentityBindingOracle({
      graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: [mint] }),
      claim,
    })

  it('the clean twin confirms with no unsat', () => {
    const v = run(transcript())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.equal('unsat' in v, false)
  })
  it('a binding sent after the self-read: no unsat', () => {
    const v = run(transcript({ bind: [24, 25] }))
    assert.equal(v.rejectedBy, 'binding_not_before_self_read')
    assert.equal('unsat' in v, false)
  })
  it('a canary minted after the self-read: no unsat', () => {
    const v = run(transcript({ mint: [30, 31] }))
    assert.equal(v.rejectedBy, 'canary_minted_after_read')
    assert.equal('unsat' in v, false)
  })
  it('a foreign act after the control: no unsat', () => {
    const late = ex('late', 5, [10, 11], 'alice', 'GET', '/settings', 200, undefined, {
      theme: 'dark',
    })
    const v = run([...transcript(), late])
    assert.equal(v.rejectedBy, 'foreign_activity_after_control')
    assert.equal('unsat' in v, false)
  })
  it('an attacker write inside the control window: no unsat', () => {
    const w = ex(
      'write',
      5,
      [10, 11],
      'mallory',
      'POST',
      '/notes',
      201,
      { text: 'n' },
      { id: 'n1' },
    )
    const v = run([...transcript(), w])
    assert.equal(v.rejectedBy, 'attacker_write_in_control_window')
    assert.equal('unsat' in v, false)
  })
  it('a reject decided before any obligation (weak canary) carries no unsat', () => {
    const v = evaluateIdentityBindingOracle({
      graph: buildEvidenceFactGraph({ exchanges: transcript(), mintedCanaries: [mint] }),
      claim: { ...claim, canary: 'short' },
    })
    assert.equal(v.rejectedBy, 'canary_weak')
    assert.equal('unsat' in v, false)
  })
})

describe('C85-W1-K3C temporal_revocation host-order rejects carry no unsat (@kernel)', () => {
  const T = 'https://app.target.test'
  const xch = (
    id: string,
    seq: number,
    path: string,
    status: number,
    o: Partial<WitnessedWireExchange> = {},
  ): WitnessedWireExchange =>
    sealWitnessedWireExchange({
      hostWitness: createHostVerifiedExchangeWitness(`k3c-${id}`),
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
    requestHeaders: { cookie: 'sid=m-k3c' },
  }
  const owner = {
    principal: 'owner',
    credentialFingerprint: 'fp-owner',
    requestHeaders: { cookie: 'sid=o-k3c' },
  }
  const DENIED = '{"error":"denied"}'
  const LINKS = '{"links":[{"url":"https://owner-only.example/plan-k3c","name":"Owner plan"}]}'
  const COLLECTION =
    '{"collection":{"id":7,"name":"Owner research","links":["https://owner-only.example/plan-k3c"]}}'
  const L = '/api/links?collection=7',
    COL = '/api/collections/7'
  const effect = (afterSeq: number, afterStatus = 404) => ({
    before: xch('eb', 5, COL, 200, { ...member, responseBody: COLLECTION }),
    after: xch('ea', afterSeq, COL, afterStatus, { ...member, responseBody: DENIED }),
  })
  const grantInput = (over: Partial<TemporalRevocationInput> = {}): TemporalRevocationInput => ({
    mode: 'same_surface_reuse',
    revocationKind: 'grant_revoke',
    revokedCredentialFingerprint: 'fp-member',
    preGrantControl: xch('pre', 1, L, 403, { ...member, responseBody: DENIED }),
    anonControl: xch('anon', 2, L, 401, { responseBody: DENIED }),
    grantEvent: xch('grant', 3, `${COL}/members`, 201, {
      ...owner,
      method: 'POST',
      requestBody: '{"user":"member"}',
    }),
    baselineAuthRead: xch('base', 4, L, 200, { ...member, responseBody: LINKS }),
    revocationEffect: effect(7),
    revocationEvent: xch('rev', 6, `${COL}/members/member`, 204, { ...owner, method: 'DELETE' }),
    postRevokeReplay: xch('replay', 8, L, 200, { ...member, responseBody: LINKS }),
    ...over,
  })

  it('the clean twin confirms with no unsat, directly and through universal impact', () => {
    const v = evaluateTemporalRevocation(grantInput())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.equal('unsat' in v, false)
  })
  it('a replay sent before the revocation rejects with no unsat (also through universal impact)', () => {
    const input = grantInput({
      postRevokeReplay: xch('replay', 6, L, 200, { ...member, responseBody: LINKS }),
    })
    const v = evaluateTemporalRevocation(input)
    assert.equal(v.rejectedBy, 'non_monotonic_revocation_sequence')
    assert.equal('unsat' in v, false)
    const u = evaluateUniversalImpact({ oracle: 'temporal_revocation', input })
    assert.deepEqual(u, v)
  })
  it('an effect refusal sent after the replay rejects with no unsat', () => {
    const input = grantInput({ revocationEffect: effect(9) })
    const v = evaluateTemporalRevocation(input)
    assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed')
    assert.equal('unsat' in v, false)
  })
  it('an ordered effect that is not refused rejects with no unsat', () => {
    const v = evaluateTemporalRevocation(grantInput({ revocationEffect: effect(7, 200) }))
    assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed')
    assert.equal('unsat' in v, false)
  })
  it('a grant sent after the baseline and an unbound pre-grant body carries no unsat', () => {
    const late = grantInput({
      grantEvent: xch('grant', 4, `${COL}/members`, 201, {
        ...owner,
        method: 'POST',
        requestBody: '{"user":"member"}',
      }),
      baselineAuthRead: xch('base', 3, L, 200, { ...member, responseBody: LINKS }),
    })
    const v = evaluateTemporalRevocation(late)
    assert.equal(v.rejectedBy, 'pre_grant_control_not_bound')
    assert.equal('unsat' in v, false)
    const unbound = grantInput({
      preGrantControl: xch('pre', 1, L, 403, {
        ...member,
        requestBody: '{"scope":"all"}',
        responseBody: DENIED,
      }),
    })
    const w = evaluateTemporalRevocation(unbound)
    assert.equal(w.rejectedBy, 'pre_grant_control_not_bound')
    assert.equal('unsat' in w, false)
    assert.equal(w.reason, v.reason, 'one reason for both arms of the reject')
  })
})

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

/** The author pin plus the independent R3-05 review pins (moved leaves, uncovered leaves, and pmr-1574986ad0b0 boundary pins). */
const ALL_FOUR_ORACLES = [
  'temporal_revocation',
  'compute_expr',
  'timing_dose',
  'identity_binding',
] as const
const BOUNDARY_PIN_ORACLES = ['temporal_revocation', 'timing_dose', 'identity_binding'] as const
const MIXED_STAMP_PIN_ORACLES = ['temporal_revocation', 'identity_binding'] as const
const UNSAT_RELAYING_ORACLES: ReadonlySet<string> = new Set(['compute_expr', 'timing_dose'])
const UNSAT_CASES = [
  { id: 'r305-c85-w1-k3c-unsat-fp', oracles: ALL_FOUR_ORACLES },
  { id: 'r305-c85-w1-k3c-review-moved-order-leaves-fp', oracles: ALL_FOUR_ORACLES },
  { id: 'r305-c85-w1-k3c-review2-uncovered-order-leaves-fp', oracles: ALL_FOUR_ORACLES },
  { id: 'r305-pmr-1574986ad0b0-review-order-boundaries-fp', oracles: BOUNDARY_PIN_ORACLES },
  { id: 'r305-pmr-1574986ad0b0-review2-mixed-stamps-fp', oracles: MIXED_STAMP_PIN_ORACLES },
] as const
for (const { id: CASE_ID, oracles } of UNSAT_CASES)
  describe(`C85-W1-K3C rejecting FP corpus pin ${CASE_ID} (@kernel)`, () => {
    interface UnsatPin {
      id: string
      side: 'fp' | 'tp'
      oracle: 'temporal_revocation' | 'compute_expr' | 'timing_dose' | 'identity_binding'
      request?: { input: TemporalRevocationInput }
      input?: unknown
      expected: { confirmed: boolean; rejectedBy: string | null; unsatCode: string | null }
    }
    const doc = readCorpus(CASE_ID) as {
      id: string
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      k3cUnsatPins: UnsatPin[]
    }
    /** One verdict per oracle, normalized to `{ confirmed, rejectedBy, unsat }`. */
    function evaluate(p: UnsatPin): {
      confirmed: boolean
      rejectedBy: string | null
      unsat?: unknown
    } {
      switch (p.oracle) {
        case 'temporal_revocation':
          return evaluateTemporalRevocation(brand(p.request!.input))
        case 'compute_expr': {
          const v = evaluateComputeExprOracle(clone(p.input) as ComputeExprInput)
          return { ...v, rejectedBy: v.rejectedBy }
        }
        case 'timing_dose': {
          const v = evaluateTimingDose(clone(p.input) as TimingDoseInput)
          return { ...v, rejectedBy: v.confirmed ? null : v.reasonCode }
        }
        case 'identity_binding': {
          const i = p.input as {
            exchanges: RawFactExchangeInput[]
            mintedCanaries: MintedCanaryInput[]
            claim: IdentityBindingClaim
          }
          const graph = buildEvidenceFactGraph({
            exchanges: i.exchanges,
            mintedCanaries: i.mintedCanaries,
          })
          return evaluateIdentityBindingOracle({ graph, claim: i.claim })
        }
      }
    }

    it('is a rejecting FP case covering its oracles, with a clean twin per oracle', () => {
      assert.equal(doc.id, CASE_ID)
      assert.equal(doc.side, 'fp')
      assert.equal(doc.expected.confirmed, false)
      for (const o of oracles) {
        const ps = doc.k3cUnsatPins.filter(p => p.oracle === o)
        assert.ok(
          ps.some(p => p.side === 'tp') && ps.some(p => p.side === 'fp'),
          `${o}: twin + bypass`,
        )
      }
      assert.equal(doc.covers.files.length, oracles.length)
    })
    for (const p of doc.k3cUnsatPins) {
      it(`${p.side.toUpperCase()} ${p.id}`, () => {
        const v = evaluate(p)
        assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
        assert.equal(v.rejectedBy, p.expected.rejectedBy)
        // Only compute_expr and timing_dose relay their UNSAT; identity_binding and temporal_revocation never attach one.
        if (!UNSAT_RELAYING_ORACLES.has(p.oracle) || p.expected.unsatCode === null)
          assert.equal('unsat' in v, false)
        else
          assertUnsat(
            v.unsat,
            p.expected.unsatCode,
            (v.unsat as { cause: { kind: string } }).cause.kind,
          )
      })
    }
  })
