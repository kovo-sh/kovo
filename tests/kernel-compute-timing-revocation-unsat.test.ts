/**
 * C85-W1-K3C (@kernel): `timing_dose` carries the typed `ObligationUnsat` from
 * `evaluateObligationTree` onto a reject that an unmet host-order obligation decided (relayed by
 * `non-authz-dispatch` as `obligationUnsat`), and exports its control spec frozen end to end. Verdict-neutral:
 * `confirmed`, the reject code and the witness are unchanged; `unsat` is present only on those rejects.
 *
 * `identity_binding` and `temporal_revocation` carry NO `unsat` (post-merge P0s
 * pmr-1574986ad0b0 / pmr-7a183445ee19): their settlements rebuild the reject (`rejectedSettlement`,
 * `UniversalImpactVerdict`) and dropped the field, so it was hollow wiring. A settlement that relays it must re-add it
 * together with its reader. Since 2B-4 the temporal pins settle on the causal kernel (the legacy oracle is deleted);
 * since 2D-4a1 the `compute_expr` pins settle on the `algebraic_eval` adapter, where every legacy pin (3-4 digit
 * operands, no twins) rejects, so its former TP twins are pinned rejecting too.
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
import * as identityBindingModule from '../src/server/kernel/oracles/identity-binding.ts'
import {
  evaluateTimingDose,
  TIMING_DOSE_BEFORE,
  type TimingDoseInput,
} from '../src/server/kernel/oracles/timing-dose.ts'
import {
  settleLegacyTemporalPin,
  type LegacyTemporalInput as TemporalRevocationInput,
} from './helpers/temporal-legacy-causal.ts'
import {
  buildAlgebraicRound,
  observedId,
  reasonOf,
  replayLegacyComputeExprPin,
  settleBuilt,
} from './helpers/algebraic-eval-round-kit.ts'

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
  it('the timing_dose spec is frozen end to end', () => {
    assertDeepFrozen(TIMING_DOSE_BEFORE, 'TIMING_DOSE_BEFORE')
  })

  it('identity_binding exports no unread control spec', () => {
    const modules = { identityBindingModule } as Readonly<Record<string, object>>
    const dead = ['IDENTITY_BINDING_BEFORE', 'IDENTITY_BINDING_OUTSIDE']
    for (const [name, mod] of Object.entries(modules))
      for (const d of dead) assert.equal(d in mod, false, `${name} exports ${d}`)
  })
})

describe('C85-W1-K3C compute_expr straddle pins on the algebraic_eval round (@kernel)', () => {
  // 2D-4a1: the legacy oracle is deleted; its pins replay through the adapter (twins missing) and all reject.
  const corpus = readCorpus('r305-c60-compute-expr-straddle-fp') as {
    kernelPins: { id: string; input: unknown }[]
  }
  for (const p of corpus.kernelPins)
    it(`${p.id}: rejects, deterministically`, () => {
      const v = replayLegacyComputeExprPin(clone(p.input))
      assert.equal(v.ok, false, p.id)
      assert.deepEqual(replayLegacyComputeExprPin(clone(p.input)), v, 'deterministic')
    })

  it('a control concurrent with challenge A rejects as an order violation', () => {
    const b = buildAlgebraicRound()
    assert.equal(settleBuilt(b).ok, true)
    const ctl = b.arm(observedId(b.round.control.delivery))
    const a = b.arm(observedId(b.round.challenges[0]!.delivery))
    // Nested inside A's span on the one clock: distinct readings, but the control no longer completes before A's send.
    const start = BigInt(a.span.startNs)
    ctl.span = { ...a.span, startNs: String(start + 1n), endNs: String(start + 2n) }
    assert.equal(reasonOf(settleBuilt(b)).split(':')[0], 'order_violation')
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
    idpIssuance: { kind: 'unbound', reason: 'no lab IdP in this fixture' },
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

/** The author pin plus the independent R3-05 review pins (moved leaves, uncovered leaves, and pmr-1574986ad0b0 boundary pins). */
const ALL_FOUR_ORACLES = [
  'temporal_revocation',
  'compute_expr',
  'timing_dose',
  'identity_binding',
] as const
const BOUNDARY_PIN_ORACLES = ['temporal_revocation', 'timing_dose', 'identity_binding'] as const
const MIXED_STAMP_PIN_ORACLES = ['temporal_revocation', 'identity_binding'] as const
const UNSAT_RELAYING_ORACLES: ReadonlySet<string> = new Set(['timing_dose'])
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
          // 2B-4: the legacy oracle is deleted; the causal kernel settles the pin and attaches no unsat.
          return settleLegacyTemporalPin(CASE_ID, p.request!.input)
        case 'compute_expr': {
          // 2D-4a1: the algebraic_eval adapter settles the legacy pin (twins missing) and relays no obligation unsat.
          const v = replayLegacyComputeExprPin(clone(p.input))
          return v.ok
            ? { confirmed: true, rejectedBy: null }
            : { confirmed: false, rejectedBy: v.unsat.reason }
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
        if (p.oracle === 'compute_expr') {
          assert.equal(
            v.confirmed,
            false,
            `${p.id}: the algebraic_eval round rejects every legacy pin`,
          )
          assert.equal('unsat' in v, false)
          return
        }
        assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
        assert.equal(v.rejectedBy, p.expected.rejectedBy)
        // Only timing_dose relays its UNSAT; the other three never attach one.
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
