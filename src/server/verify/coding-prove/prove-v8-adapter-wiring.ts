/**
 * LKD W1c Step 1: routes a kernel v8 family round to its collapsed causal adapter (`layer: verify`; no sends here).
 *  - `temporal_revocation` `same_surface_reuse` settles through `prove-temporal-revocation-settlement.ts`;
 *  - a `cryptographic_scope_replay` or `parser_cache_differential` round that tags a `plant` (the victim's own write of a
 *    host-minted secret, a tag no kernel v8 role field uses) is a persona-bounded claim: the actor's probe reads that
 *    secret across a tenant line. It never falls back to the v8 family handler: an open role, an unarmed control, an
 *    opaque persona or an adapter miss is a typed reject;
 *  - every other round has no adapter and keeps the v8 family handler.
 *
 * A planted read across a proven tenant line stands as an open policy before any of this (`preparations/terminal.ts`,
 * `prove-unrefused-foreign-read.ts`): no wire fact tells a share from a leak. What is left settles here.
 *
 * A persona-bounded round confirms only when BOTH hold over one ledger: the family adapter (`adaptCryptoScopeReplay` /
 * `adaptParserCacheDiff`, each an `evaluateCausalProof` discharge behind its own gates) accepts it, and
 * `kernel.evaluateCausalProof` discharges the same boundary and disclosure as a `sensitive_disclosure` request. The
 * second supplies the witness, the KIS capsule and the run-wide grant provenance veto the adapters leave to their
 * caller; the first can only refuse. The capsule therefore replays the disclosure, not the adapter's own gates, until the
 * id-addressed sealer takes these families (Step 2).
 */
import { isRealTenant } from '../../core/auth/unauthenticated-persona.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { sealLedger } from '../../kernel/causal/adapters/authz-causal-bridge.ts'
import {
  adaptCryptoScopeReplay,
  type PersonaBounded,
} from '../../kernel/causal/adapters/crypto-scope-replay-adapter.ts'
import { ledgerWriteFloor } from '../../kernel/causal/adapters/ledger-write-floor.ts'
import type { CausalAdapterEvaluation } from '../../kernel/causal/adapters/non-authz-causal-adapter.ts'
import { adaptParserCacheDiff } from '../../kernel/causal/adapters/parser-cache-diff-adapter.ts'
import type { ReadDisclosureEffect } from '../../kernel/causal/effects/read-disclosure-effect.ts'
import type { SensitiveDisclosureCausalRequest } from '../../kernel/index.ts'
import { personaTenancyContrast, type PersonaCustody } from '../../kernel/ir/persona-privilege.ts'
import { isAncestorTenant } from '../../kernel/support/tenant-boundary-relation.ts'
import type { CustodyArm } from '../../kernel/support/typed-outcome.ts'
import { assertNever } from '../../run-status.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { armWith, causalMissRejection, type CausalUnarmed } from './causal/producer-kit.ts'
import { parseProveJsonPath, v8FamilySpecOf } from './oracle-spec-registry.ts'
import { V8_CAUSAL_ADAPTERS, type V8CausalAdapter } from './oracle-spec-v8-rows.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import {
  citedArmsOf,
  judgeDisclosure,
  unarmedControlGapOf,
} from './projector/disclosure-settlement.ts'
import { judgeKernelWithKis } from './projector/kernel-kis-judge.ts'
import {
  buildSensitiveDisclosureCausalRequest,
  type SensitiveDisclosureBindResult,
  type SensitiveDisclosureCausalSpec,
} from './prove-causal-disclosure-producer.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { oracleModeContractsOf, roleArmOf } from './prove-oracle-routing.ts'
import { personaInfoOf } from './prove-persona-info.ts'
import { withRejectFacts, type RoundRejectFacts } from './prove-reject-facts-types.ts'
import { withSettledProbe } from './prove-receipt-probe.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { arityRoleSlotGap, roleSlotGapReject } from './prove-role-arity.ts'
import type { ProofRoundEnvelope } from './prove-round-envelope.ts'
import { adjudicateRoundProbe } from './prove-round-probe.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { settlesTemporalSameSurface } from './prove-temporal-revocation-settlement.ts'
import { tenantHierarchyOf } from './prove-tenancy-kernel-input.ts'
import { confirmedSettlement, rejectedSettlement } from './prove-terminal-evidence.ts'

/** The slot whose tag makes a round a persona-bounded claim. */
const PLANT = 'plant'
/** The registered call whose anonymous-control gate and claim shape these rounds share. */
export const V8_DISCLOSURE_CALL = { oracle: 'sensitive_disclosure', mode: 'secret_mint' } as const

/** Per adapter: its probe's slot, then its own arms' slots (adapter arm -> slot). */
const SLOTS = {
  crypto_scope_replay: {
    probe: 'replayedAcceptance',
    arms: {
      issuance: 'sourceValidIssuance',
      sourceUse: 'served',
      tampered: 'tamperedSignatureControl',
    },
  },
  cache_primed: {
    probe: 'attackerProbe',
    arms: { withheld: 'cleanControl', prime: 'victimOrPrimeRequest' },
  },
  framing_differential: { probe: 'differentialProbe', arms: { canonical: 'cleanControl' } },
} as const satisfies Readonly<
  Record<
    V8CausalAdapter,
    { readonly probe: string; readonly arms: Readonly<Record<string, string>> }
  >
>

interface PersonaBoundedRoute {
  readonly kind: 'persona_bounded'
  readonly oracle: string
  /** The adapters the round may name (more than one: no registered mode, and its probe slots name none or several). */
  readonly adapters: readonly V8CausalAdapter[]
}
export type V8AdapterRoute =
  | { readonly kind: 'temporal_revocation' }
  | PersonaBoundedRoute
  | { readonly kind: 'no_adapter' }

/** Where a round settles, from its oracle, its mode and its slot tags alone (never a verdict). */
export function v8AdapterRouteOf(
  input: Pick<ProofScriptInput, 'oracle' | 'mode'>,
  exchanges: readonly RecordedProveExchange[],
): V8AdapterRoute {
  if (settlesTemporalSameSurface(input)) return { kind: 'temporal_revocation' }
  const oracle = v8FamilySpecOf(input.oracle)?.canonicalName
  const byMode = Object.entries(V8_CAUSAL_ADAPTERS).find(([family]) => family === oracle)?.[1]
  const tagged = new Set(exchanges.map(e => e.roleTag))
  if (oracle === undefined || byMode === undefined || !tagged.has(PLANT))
    return { kind: 'no_adapter' }
  const wired: readonly (readonly [string, V8CausalAdapter])[] = Object.entries(byMode)
  const named = wired.find(([mode]) => mode === input.mode)?.[1]
  const all = wired.map(([, adapter]) => adapter)
  const probed = all.filter(a => tagged.has(SLOTS[a].probe))
  return {
    kind: 'persona_bounded',
    oracle,
    adapters: named !== undefined ? [named] : probed.length === 1 ? probed : all,
  }
}

interface ClaimGap {
  readonly kind: 'gap'
  readonly oracle: string
  readonly reasonCode: string
  readonly hint: string
  readonly facts: RoundRejectFacts | null
}
/** A round's claim: every slot held by exactly one recorded exchange, and the disclosure it cites. */
interface PersonaBoundedClaim {
  readonly kind: 'claim'
  readonly oracle: string
  readonly adapter: V8CausalAdapter
  readonly probe: RecordedProveExchange
  /** The victim's own write of the secret. */
  readonly plant: RecordedProveExchange
  /** The adapter's own arms (adapter arm name -> exchange id). */
  readonly own: Readonly<Record<string, string>>
  readonly spec: SensitiveDisclosureCausalSpec
}
/** What the preparation readied: the claim's gap, its standing as an open policy, or the claim with its host binding. */
export type PreparedPersonaBounded =
  | ClaimGap
  | {
      readonly kind: 'standing'
      readonly adapter: V8CausalAdapter
      readonly result: RoundExecutionResult
    }
  | {
      readonly kind: 'bound'
      readonly claim: PersonaBoundedClaim
      readonly bound: SensitiveDisclosureBindResult
    }

/**
 * The claim a planted round makes, or the open / doubled slot (or missing `fieldPath`) that keeps it from making one. A
 * claim's probe is adjudicated on the round: no adapter probe slot anchors a round by its tag, and the host sends its own
 * replays and refuters after the probe, so an open policy or a rejection would otherwise be sealed on one of those.
 */
export function personaBoundedClaimOf(
  core: ProveHostCore,
  state: RoundState,
  { oracle, adapters }: PersonaBoundedRoute,
): PersonaBoundedClaim | ClaimGap {
  const gap = (reasonCode: string, hint: string, facts: RoundRejectFacts | null = null) =>
    ({ kind: 'gap', oracle, reasonCode, hint, facts }) as const
  const [adapter, ...others] = adapters
  if (adapter === undefined || others.length > 0)
    return gap(
      'ambiguous_witness_role',
      `Bind exactly one probe slot: ${adapters.map(a => SLOTS[a].probe).join(' or ')}.`,
    )
  const { probe: probeSlot, arms: ownSlots } = SLOTS[adapter]
  const modes = oracleModeContractsOf(oracle, undefined)
  const slots = [PLANT, 'lowBefore', probeSlot, ...Object.values<string>(ownSlots)]
  const slotGap = arityRoleSlotGap(
    core.personaMap.keys(),
    state.exchanges,
    modes,
    Object.fromEntries(slots.map(s => [s, { min: 1, max: 1 }])),
  )
  if (slotGap !== null) {
    const { code, hint } = roleSlotGapReject(slotGap)
    return gap(code, hint, slotGap)
  }
  const armAt = (slot: string): RecordedProveExchange => {
    const held = roleArmOf(state.exchanges, modes, slot)
    if (held.kind !== 'one') throw new Error(`slot ${slot} passed its arity check without one arm`)
    return held.arm
  }
  const raw = effectiveProveArgs(state.bindings)['fieldPath']
  const usage =
    "Name the secret's JSON path in the probe's answer: kovo.probe(fn, { params: { fieldPath } }) or --args fieldPath."
  if (typeof raw !== 'string' && !Array.isArray(raw)) return gap('missing_disclosure_claim', usage)
  let fieldPath: readonly string[]
  try {
    fieldPath = parseProveJsonPath(raw)
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    return gap('missing_disclosure_claim', `${usage} ${err.message}`)
  }
  const probe = armAt(probeSlot)
  const plant = armAt(PLANT)
  adjudicateRoundProbe(state, probe, slots.map(armAt))
  return {
    kind: 'claim',
    oracle,
    adapter,
    probe,
    plant,
    own: Object.fromEntries(
      Object.entries<string>(ownSlots).map(([arm, slot]) => [arm, armAt(slot).exchangeId]),
    ),
    spec: {
      mode: 'secret_mint',
      plant: plant.exchangeId,
      viewerBaseline: { kind: 'observed', arm: armAt('lowBefore').exchangeId },
      exposure: probe.exchangeId,
      fieldPath,
      withheldPair: { kind: 'untagged' },
    },
  }
}

/**
 * The grant the host declares for a persona alone: platform scope, else its own tenant (a parent tenant relates two
 * personas, so `partiesOf` reads it). A persona the run does not configure, or one whose tenant is absent or a
 * "no tenant" sentinel, is `opaque`; nothing is read from its name.
 */
export function personaCustodyOf(
  core: Pick<ProveHostCore, 'personaMap'>,
  persona: string,
): PersonaCustody {
  if (canonicalPersonaId(persona) === ANONYMOUS_PERSONA)
    return { personaHandle: persona, privilege: { kind: 'anon' } }
  const info = personaInfoOf(core, persona)
  const opaque = { personaHandle: persona, privilege: { kind: 'opaque' } } as const
  if (!info.authenticated) return opaque
  if (info.platformScope === true)
    return {
      personaHandle: persona,
      privilege: { kind: 'declared', grants: [{ kind: 'platform' }] },
    }
  const { tenant } = info
  if (typeof tenant !== 'string' || !isRealTenant(tenant)) return opaque
  return {
    personaHandle: persona,
    privilege: { kind: 'declared', grants: [{ kind: 'tenant', tenant }] },
  }
}

/**
 * The claim's two sides. The actor also reaches the victim's tenant when the host's sealed hierarchy puts either tenant
 * above the other, at any depth: a parent may read its child, and a child is a member of its parent (fail closed).
 * Two tenants that only share a parent are siblings, and neither reaches the other.
 */
function partiesOf(
  core: ProveHostCore,
  actorPersona: string,
  victimPersona: string,
): Pick<PersonaBounded, 'actor' | 'victim'> {
  const actor = personaCustodyOf(core, actorPersona)
  const victim = personaCustodyOf(core, victimPersona)
  if (actor.privilege.kind !== 'declared' || victim.privilege.kind !== 'declared')
    return { actor, victim }
  const hierarchy = tenantHierarchyOf(core)
  const own = actor.privilege.grants
  const reached = victim.privilege.grants.filter(
    v =>
      v.kind === 'tenant' &&
      own.some(
        a =>
          a.kind === 'tenant' &&
          (isAncestorTenant(a.tenant, v.tenant, hierarchy).ancestor ||
            isAncestorTenant(v.tenant, a.tenant, hierarchy).ancestor),
      ),
  )
  return {
    actor: { ...actor, privilege: { kind: 'declared', grants: [...own, ...reached] } },
    victim,
  }
}

/** The host's declared grants prove a tenant line between the two (an undeclared or related side proves none). */
export function crossesTenantLine(
  core: ProveHostCore,
  actorPersona: string,
  victimPersona: string,
): boolean {
  const { actor, victim } = partiesOf(core, actorPersona, victimPersona)
  return personaTenancyContrast(actor.privilege, victim.privilege) === 'disjoint'
}

type CrossTenantBoundary = Extract<
  SensitiveDisclosureCausalRequest['boundary'],
  { readonly dimension: 'cross_tenant' }
>
type CitedSecretMint = Extract<
  SensitiveDisclosureCausalRequest['disclosure'],
  { readonly kind: 'secret_mint' }
>
type SecretMint = Extract<ReadDisclosureEffect, { readonly kind: 'secret_mint' }>
type AdapterUnarmed = 'ledger_unsealed' | 'arm_uncited' | 'baseline_unobserved'

/** Runs the claim's adapter over the one sealed ledger every arm is cited from (a missing arm is never synthesized). */
function evaluateV8Adapter(
  claim: Pick<PersonaBoundedClaim, 'adapter' | 'own'>,
  parties: Pick<PersonaBounded, 'actor' | 'victim'>,
  boundary: CrossTenantBoundary,
  cited: CitedSecretMint,
  ledger: SensitiveDisclosureCausalRequest['ledger'],
): CausalAdapterEvaluation | CausalUnarmed<AdapterUnarmed> {
  return armWith<AdapterUnarmed, CausalAdapterEvaluation>(miss => {
    const sealed = sealLedger(ledger)
    if (sealed === null) return miss('ledger_unsealed')
    const named = new Set<string>()
    const arm = (id: string | undefined): CustodyArm => {
      const held = id === undefined ? undefined : sealed.arms.get(id)
      if (held === undefined) return miss('arm_uncited')
      named.add(held.fact.exchangeId)
      return held
    }
    const own = (name: string): CustodyArm => arm(claim.own[name])
    const baseline = cited.viewerBaseline
    if (baseline.kind !== 'observed') return miss('baseline_unobserved')
    const c = boundary.control
    const control: PersonaBounded['control'] =
      c.kind === 'canonical_op_denied'
        ? { ...c, ctrl: arm(c.ctrl), peerOwn: arm(c.peerOwn) }
        : { ...c, ctrl: arm(c.ctrl) }
    const secret: SecretMint = {
      ...cited,
      plant: arm(cited.plant),
      viewerBaseline: { kind: 'observed', arm: arm(baseline.arm) },
      exposure: arm(cited.exposure),
      anonControl: arm(cited.anonControl),
    }
    const bounded: PersonaBounded = { ...parties, control, premises: [] }
    // Read once every role arm is named, so no cited arm poisons its own window (`ledger-write-floor.ts`).
    const floored = (): SecretMint => ({
      ...secret,
      otherWrites: ledgerWriteFloor(
        sealed.p,
        [...sealed.arms.values()],
        named,
      )(secret.otherWrites, []),
    })
    switch (claim.adapter) {
      case 'crypto_scope_replay': {
        const arms = {
          issuance: own('issuance'),
          sourceUse: own('sourceUse'),
          tampered: own('tampered'),
          replay: secret.exposure,
        }
        const effect = { kind: 'read_disclosure', disclosure: floored() } as const
        return adaptCryptoScopeReplay(
          { family: 'cryptographic_scope_replay', ...bounded, ...arms, effect },
          sealed.p,
        )
      }
      case 'cache_primed': {
        const arms = { withheld: own('withheld'), prime: own('prime') }
        return adaptParserCacheDiff(
          {
            family: 'parser_cache_differential',
            mode: 'cache_primed',
            ...bounded,
            ...arms,
            disclosure: floored(),
          },
          sealed.p,
        )
      }
      case 'framing_differential': {
        const arms = { canonical: own('canonical'), probe: secret.exposure }
        const effect = { kind: 'read_disclosure', disclosure: floored() } as const
        return adaptParserCacheDiff(
          {
            family: 'parser_cache_differential',
            mode: 'framing_differential',
            ...bounded,
            ...arms,
            effect,
          },
          sealed.p,
        )
      }
      default:
        return assertNever(claim.adapter, 'V8CausalAdapter')
    }
  })
}

/** Settles a planted v8 round: the adapter must accept it, then `kernel.evaluateCausalProof` mints the only witness. */
export function settlePersonaBoundedRound(
  core: ProveHostCore,
  envelope: ProofRoundEnvelope,
  round: PreparedPersonaBounded,
): RoundExecutionResult {
  if (round.kind === 'gap') {
    core.onCounter?.(`coding_prove.v8_adapter.gap.${round.reasonCode}`)
    return withRejectFacts(
      rejectedSettlement(undefined, round.reasonCode, round.hint, round.oracle),
      round.facts,
    )
  }
  if (round.kind === 'standing') {
    core.onCounter?.(`coding_prove.v8_adapter.${round.adapter}.standing.${round.result.reasonCode}`)
    return round.result
  }
  const { claim, bound } = round
  const path = normalizePathTemplate(claim.probe.path)
  const count = (outcome: string) =>
    core.onCounter?.(`coding_prove.v8_adapter.${claim.adapter}.${outcome}`)
  const unarmed = (reason: string) => {
    count(`unarmed.${reason}`)
    return rejectedSettlement(
      path,
      'causal_disclosure_unarmed',
      `Host custody could not arm the ${claim.adapter} claim: ${reason}.`,
      `causal_disclosure_unarmed.${reason}`,
    )
  }
  if (bound.kind === 'unarmed')
    return withRejectFacts(unarmed(bound.reason.kind), unarmedControlGapOf(bound.reason))
  const { boundary, disclosure } = bound.binding
  if (boundary.dimension !== 'cross_tenant') return unarmed('actor_shares_victim_tenant')
  if (disclosure.kind !== 'secret_mint') return unarmed('secret_mint_unbound')
  const request = buildSensitiveDisclosureCausalRequest(bound.binding, envelope.factExchanges)
  const victim = envelope.exchanges.find(e => e.exchangeId === boundary.entitlement.victim)
  if (victim === undefined) return unarmed('arm_unrecorded')
  const parties = partiesOf(core, claim.probe.actorPersona, victim.actorPersona)
  const { verdict: gated } = judgeKernelWithKis(core, {
    family: 'v8_adapter',
    evaluate: () =>
      evaluateV8Adapter(
        claim,
        parties,
        boundary,
        { ...disclosure, otherWrites: request.disclosure.otherWrites },
        request.ledger,
      ),
    veto: () => null,
    capture: () => ({ kind: 'direct', probeIds: [claim.probe.exchangeId] }),
  })
  if ('kind' in gated) return unarmed(gated.reason)
  if (!gated.ok) {
    count(`rejected.${gated.rejectCode}`)
    return causalMissRejection(path, { family: request.family, ...gated }, claim.oracle)
  }
  const settled = judgeDisclosure(core, { kind: 'sealed', request })
  if (settled.kind === 'unarmed') return unarmed(settled.reason.kind)
  const { result } = settled
  if (!result.ok) {
    count(`vetoed.${result.rejectCode}`)
    return causalMissRejection(path, result, claim.oracle)
  }
  count('confirmed')
  const receipt = {
    oracle: claim.oracle,
    causalAdapter: claim.adapter,
    exchangeIds: [...new Set([...citedArmsOf(request), ...Object.values(claim.own)])],
  }
  // The host replays its denied controls after the probe, and no adapter probe slot anchors a round by its tag.
  return withSettledProbe(
    confirmedSettlement(result.verdict, path, result.verdict.reason, receipt),
    claim.probe.exchangeId,
  )
}
