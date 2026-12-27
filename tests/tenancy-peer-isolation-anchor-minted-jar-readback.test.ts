/**
 * @kernel
 * R3-05 P0 kernel-r305-recall-2a607a6b5-287abde7d8fc-p0-1c4a98fea0 (`oracles/tenancy-peer-isolation.ts`): the BH49
 * same-principal readback binding (`sameRequestPlane` / `isReadbackOfAnchor`) pairs the anchor and the owner after-read
 * as `same_wire` only. recall-2a607a6b51 also bound an after-read riding a jar cookie value the anchor's OWN sealed
 * broker custody minted; mint provenance proves jar continuity, never one tenant view, so an anchor response that
 * re-issues the tenant selector cookie moved the after-read into another context and its delete-mode 404 confirmed.
 * A per-response rotated cookie differs exactly like that selector (one jar cookie, one anchor-minted value), so no
 * value-only rule separates them.
 *
 *  - Every `anchorMintArms` pin of the corpus case replays through `evaluateTenancyCanary` with its sealed arm
 *    identities and the anchor's projected broker custody: fp pins reject `readback_operation_mismatch`, the
 *    `same_wire` readbacks (one noisy: a same-value re-issue and reordered atoms) confirm.
 *  - Family AN (`scripts/lib/clean-twin-mutators-r305-an-anchor-minted-jar-readback.mts`, rule 8) has the anchor mint
 *    a jar cookie the after-read then rides, over this case's delete seed and a write-mode corpus seed; every variant
 *    must reject.
 * Synthetic generic fixtures only (`owner_a` / `member_b`, `tenant-a` / `tenant-b`); defensive QA verification.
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

const CASE_ID = 'r305-anchor-minted-jar-readback-9ac6787f96f2-fp'
const MISMATCH = 'readback_operation_mismatch'
type Transition =
  | { kind: 'minted'; name: string; valueHmac: string }
  | { kind: 'cleared'; name: string }
interface ArmPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly anchor: string
  readonly after: string
  readonly anchorMints: readonly Transition[]
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
}
type Case = PinnedCorpusCase & {
  readonly anchorMintArms: {
    readonly custody: { readonly hostPersonaBinding: unknown }
    readonly identities: Readonly<Record<string, unknown>>
    readonly pins: readonly ArmPin[]
  }
}
const readCase = <C>(id: string): C =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as C
const CASE = readCase<Case>(CASE_ID)
const ARMS = CASE.anchorMintArms
const kernel = createKernel()

/** The pinned case's exact parity-harness input (identity-less pre-W1 arms, no broker custody). */
function legacyInput(c: PinnedCorpusCase = CASE): TenancyCanaryInput {
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return structuredClone(input)
}
const identity = (name: string) => {
  const raw = ARMS.identities[name]
  assert.ok(raw !== undefined, `unknown identity ${name}`)
  const sealed = freezeHostArmIdentity(raw)
  assert.equal(sealed.kind, 'attested', `${name} must seal attested`)
  return sealed
}
type Attested = Extract<ReturnType<typeof identity>, { kind: 'attested' }>

/**
 * The pinned input with every exchange's sealed arm identity and the anchor's projected broker custody. The sealed arm
 * is the authoritative cookie plane here (the broker scrubs custodied credentials off the recorded headers), so the
 * raw `cookie` line the identity-less replay reads is dropped.
 */
function attestedInput(pin: ArmPin): TenancyCanaryInput {
  const base = legacyInput()
  const [anchorId, afterId] = [
    base.beforeReadExchange?.exchangeId,
    base.afterReadExchange?.exchangeId,
  ]
  const probeId = base.probeExchange.exchangeId
  const anchorArm = identity(pin.anchor) as Attested
  const custody = {
    kind: 'projected' as const,
    custody: {
      wireCredentialAtoms: anchorArm.atoms.map(t => ({
        carrier: t.carrier,
        name: t.name,
        valueHmac: t.valueHmac,
      })),
      setCookieTransitions: pin.anchorMints,
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: ARMS.custody.hostPersonaBinding,
    },
  }
  return patchExchanges(base, ex => {
    const name =
      ex.actorPersona === null
        ? 'anonymous'
        : ex.exchangeId === probeId
          ? 'prober'
          : ex.exchangeId === afterId
            ? pin.after
            : pin.anchor
    const { cookie: _cookie, ...requestHeaders } = (ex.requestHeaders ?? {}) as Record<
      string,
      string
    >
    return {
      ...ex,
      requestHeaders,
      armIdentity: identity(name),
      ...(ex.exchangeId === anchorId ? { wireAuthCustody: custody } : {}),
    }
  }) as TenancyCanaryInput
}
const signature = (input: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`
}
const want = (p: ArmPin): string =>
  p.expected.confirmed ? 'confirmed' : `authz_effect/${p.expected.rejectedBy}`

describe('P0 9ac6787f96f2: an after-read riding an anchor-minted jar cookie never binds the readback', () => {
  it('the corpus case is a rejecting FP pin carrying both fp and tp arm pins', () => {
    assert.equal(CASE.id, CASE_ID)
    assert.equal(CASE.side, 'fp')
    assert.equal(CASE.expected.confirmed, false)
    const sides = new Set(ARMS.pins.map(p => p.side))
    assert.ok(sides.has('fp') && sides.has('tp'))
    for (const p of ARMS.pins) assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
  })

  it('the parity-harness replay (pre-W1 arms) rejects with the readback mismatch', () => {
    assert.equal(signature(legacyInput()), 'authz_effect/effect_policy_open')
  })

  for (const p of ARMS.pins)
    it(`${p.side} ${p.id}`, () => {
      assert.equal(signature(attestedInput(p)), 'authz_effect/effect_policy_open')
    })
})

describe('Family AN: the anchor mints a jar cookie the after-read rides (R3-05 rule 8)', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_an_anchor_minted_jar_readback',
  )
  const deleteSeed = attestedInput(ARMS.pins.find(p => p.id === 'same-wire-readback')!)
  // A write-mode seed: the sibling-context case's shared-context teammates confirm a same-tenant overwrite whose owner
  // anchor / after-read ride one attested jar identity (its replay test pins the same input).
  const writeSeed = ((): TenancyCanaryInput => {
    type Sib = PinnedCorpusCase & {
      readonly siblingAbsenceArms: {
        readonly siblingMints: readonly { canary: string; mintedInExchangeId: string }[]
        readonly identities: Readonly<Record<string, unknown>>
      }
    }
    const sib = readCase<Sib>('r305-sibling-whole-session-context-11f57fe1cb58-fp')
    const base = legacyInput(sib)
    const owner = base.beforeReadExchange?.actorPersona
    const ownerTenant = base.beforeReadExchange?.actorTenant ?? ''
    const id = (n: string) => freezeHostArmIdentity(sib.siblingAbsenceArms.identities[n])
    const armed = patchExchanges(base, ex => ({
      ...ex,
      armIdentity: id(
        ex.actorPersona === null
          ? 'anonymous'
          : ex.actorPersona === owner
            ? 'owner_shared'
            : 'prober_shared',
      ),
    })) as TenancyCanaryInput
    const mints = sib.siblingAbsenceArms.siblingMints.map(m => ({
      canary: m.canary,
      ownerPersona: owner ?? '',
      ownerTenant,
      purpose: 'victim_seed' as const,
      mintedInExchangeId: m.mintedInExchangeId,
    }))
    return { ...armed, hostMintLedger: [...armed.hostMintLedger, ...mints] }
  })()
  const seeds = { delete: deleteSeed, write: writeSeed } as const
  const subject = (input: TenancyCanaryInput): FuzzSubject => ({
    kind: 'oracle_input',
    oracle: 'tenancy_canary',
    input,
  })

  it('both seeds confirm and both variants register', () => {
    for (const [mode, seed] of Object.entries(seeds)) {
      assert.equal(seed.mode, mode)
      assert.equal(signature(seed), 'authz_effect/effect_policy_open', mode)
    }
    assert.deepEqual(
      points.map(p => p.variant),
      ['mint_swapped_jar_cookie', 'mint_introduced_jar_cookie'],
    )
  })

  for (const p of points)
    for (const [mode, seed] of Object.entries(seeds))
      it(`${p.variant} (${mode}) rejects with the readback mismatch`, () => {
        const r = p.mutate(subject(seed))
        assert.ok(r.applied, r.applied ? '' : r.reason)
        const input = (r.mutated as { readonly input: TenancyCanaryInput }).input
        assert.equal(signature(input), 'authz_effect/effect_policy_open')
      })

  it('skips a read-mode input and an identity-less after-read', () => {
    const [p] = points
    assert.equal(p!.mutate(subject({ ...deleteSeed, mode: 'read' })).applied, false)
    assert.equal(p!.mutate(subject(legacyInput())).applied, false)
  })
})
