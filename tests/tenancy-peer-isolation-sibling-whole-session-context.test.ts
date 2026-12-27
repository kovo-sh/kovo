/**
 * @kernel
 * R3-05 P0 kernel-r305-recall-79f6b92e9-6c9108a7905f-p0-cd465af3e9 (`oracles/tenancy-peer-isolation.ts`): the
 * `sibling_canary_absence` owner / prober read pair binds `any_principal` only. recall-79f6b92e91 also bound two
 * same-tenant attested personas whose context atoms differ (`atoms_differ`) when the prober read was `same_wire` with
 * the probe, which binds the prober read to the probe, never to the owner: a teammate whose whole session rides another
 * sub-tenant selector reads a selector-scoped listing omitting the owner rows, and the sibling witness credited peer
 * isolation. A per-session jar cookie differs exactly like a selector (one jar cookie, another value), so no value-only
 * rule separates them.
 *
 *  - Every `siblingAbsenceArms` pin of the corpus case replays through `evaluateTenancyCanary` with its sealed arm
 *    identities and sibling mints: fp pins reject `missing_peer_isolation_denial_witness`, the shared-context teammates
 *    (`other_persona_same_scope`) confirm.
 *  - Family AM (`scripts/lib/clean-twin-mutators-r305-am-prober-session-context.mts`, rule 8) moves the prober's whole
 *    session context off the confirming shared-context seed; every variant must reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { patchExchanges, type FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { freezeHostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CASE_ID = 'r305-sibling-whole-session-context-11f57fe1cb58-fp'
/** Independent R3-05 review near-miss: shared context atoms, but a prober principal the kernel cannot tell apart. */
const REVIEW_CASE_ID = 'r305-sibling-prober-shared-context-unbound-principal-de6bed2b06-fp'
const MISSING = 'missing_peer_isolation_denial_witness'
interface ArmPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly owner: string
  readonly prober: string
  readonly probe: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
}
type Case = PinnedCorpusCase & {
  readonly siblingAbsenceArms: {
    readonly siblingMints: readonly {
      readonly canary: string
      readonly mintedInExchangeId: string
    }[]
    readonly identities: Readonly<Record<string, unknown>>
    readonly pins: readonly ArmPin[]
  }
}
const loadCase = (id: string): Case =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Case
const CASE = loadCase(CASE_ID)
const ARMS = CASE.siblingAbsenceArms
const kernel = createKernel()

/** The pinned case's exact parity-harness input (identity-less pre-W1 arms, no sibling mints). */
function legacyInput(c: Case = CASE): TenancyCanaryInput {
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return structuredClone(input)
}
const identity = (name: string, arms: Case['siblingAbsenceArms'] = ARMS) => {
  const raw = arms.identities[name]
  assert.ok(raw !== undefined, `unknown identity ${name}`)
  const sealed = freezeHostArmIdentity(raw)
  assert.equal(sealed.kind, 'attested', `${name} must seal attested`)
  return sealed
}

/** The pinned input with the sibling mints and every exchange's sealed arm identity (owner / prober read / probe). */
function attestedInput(pin: ArmPin, c: Case = CASE): TenancyCanaryInput {
  const base = legacyInput(c)
  const owner = base.beforeReadExchange?.actorPersona
  const probeId = base.probeExchange.exchangeId
  const ownerTenant = base.beforeReadExchange?.actorTenant ?? ''
  const mints = c.siblingAbsenceArms.siblingMints.map(m => ({
    canary: m.canary,
    ownerPersona: owner ?? '',
    ownerTenant,
    purpose: 'victim_seed' as const,
    mintedInExchangeId: m.mintedInExchangeId,
  }))
  const armed = patchExchanges(base, ex => {
    const who = ex.actorPersona
    const name =
      who === null
        ? 'anonymous'
        : who === owner
          ? pin.owner
          : ex.exchangeId === probeId
            ? pin.probe
            : pin.prober
    return { ...ex, armIdentity: identity(name, c.siblingAbsenceArms) }
  }) as TenancyCanaryInput
  return { ...armed, hostMintLedger: [...armed.hostMintLedger, ...mints] }
}
const signature = (input: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`
}
const want = (p: ArmPin): string =>
  p.expected.confirmed ? 'confirmed' : `authz_effect/${p.expected.rejectedBy}`

describe('P0 11f57fe1cb58: a prober listing read in another sub-tenant context never witnesses peer isolation', () => {
  it('the corpus case is a rejecting FP pin carrying both fp and tp arm pins', () => {
    assert.equal(CASE.id, CASE_ID)
    assert.equal(CASE.side, 'fp')
    assert.equal(CASE.expected.confirmed, false)
    const sides = new Set(ARMS.pins.map(p => p.side))
    assert.ok(sides.has('fp') && sides.has('tp'))
    for (const p of ARMS.pins) assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
  })

  it('the parity-harness replay (pre-W1 arms, no sibling mints) rejects with the missing witness', () => {
    assert.equal(signature(legacyInput()), 'authz_effect/effect_policy_open')
  })

  for (const p of ARMS.pins)
    it(`${p.side} ${p.id}`, () => {
      assert.equal(signature(attestedInput(p)), 'authz_effect/effect_policy_open')
    })
})

describe('R3-05 review near-miss: shared context atoms never bind an unrelatable prober principal', () => {
  const c = loadCase(REVIEW_CASE_ID)
  it('the review case is a rejecting FP pin with a confirming shared-context control', () => {
    assert.equal(c.id, REVIEW_CASE_ID)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.siblingAbsenceArms.pins.some(p => p.side === 'tp'))
    for (const p of c.siblingAbsenceArms.pins)
      assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
    assert.equal(signature(legacyInput(c)), 'authz_effect/effect_policy_open')
  })
  for (const p of c.siblingAbsenceArms.pins)
    it(`${p.side} ${p.id}`, () => {
      assert.equal(signature(attestedInput(p, c)), 'authz_effect/effect_policy_open')
    })
})

describe('Family AM: the prober session moves to another context (R3-05 rule 8)', () => {
  const seedPin = ARMS.pins.find(p => p.id === 'shared-context-teammates')!
  const seed = (): FuzzSubject => ({
    kind: 'oracle_input',
    oracle: 'tenancy_canary',
    input: attestedInput(seedPin),
  })
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_am_prober_session_context',
  )

  it('the shared-context seed confirms and both variants register', () => {
    assert.equal(signature(attestedInput(seedPin)), 'authz_effect/effect_policy_open')
    assert.deepEqual(
      points.map(p => p.variant),
      ['swap_context_atom', 'add_context_atom'],
    )
  })

  for (const p of points)
    it(`${p.variant} rejects with the missing peer-isolation witness`, () => {
      const r = p.mutate(seed())
      assert.ok(r.applied, r.applied ? '' : r.reason)
      const input = (r.mutated as { readonly input: TenancyCanaryInput }).input
      assert.equal(signature(input), 'authz_effect/effect_policy_open')
    })

  it('skips a supplied collection baseline and a non-peer input', () => {
    const [p] = points
    const s = seed() as { kind: 'oracle_input'; oracle: string; input: TenancyCanaryInput }
    const baseline = {
      ...s,
      input: { ...s.input, attackerBaselineExchange: s.input.probeExchange },
    }
    assert.equal(p!.mutate(baseline).applied, false)
    const { peerIsolation: _peer, ...cross } = s.input
    assert.equal(p!.mutate({ ...s, input: cross }).applied, false)
  })
})
