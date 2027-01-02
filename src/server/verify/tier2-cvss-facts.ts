/**
 * The CVSS axes of a Tier 2 Live Verified row, read off the sealed attempt its reviewer judged (pure, zero I/O). Host
 * records only: of the reviewer's reply, only the data class the host attested against cited source reaches a score
 * (`policy-corroboration/effect-data-class.ts`). Whatever the capsule does not settle stays `unattested` or
 * uncrossed, which `deriveTier2VerifiedCvss31` scores as the lower arm.
 */
import {
  cvssV31BaseScore,
  cvssV31Severity,
  cvssV31Vector,
  type CvssV31Components,
  type CvssV31Impact,
} from '../../shared/cvss-v31.ts'
import { assertNever } from '../../shared/run-status.ts'
import { canonicalRole } from '../core/auth/declared-role-rank.ts'
import { reachedPersonaOf } from '../core/ports/sealed-effect-witness.ts'
import {
  assessTenantBoundaryRelation,
  holdsPlatformScope,
  type BoundaryActor,
} from '../kernel/support/tenant-boundary-relation.ts'
import {
  deriveTier2VerifiedCvss31,
  type Tier2CvssFacts,
  type Tier2VerifiedCvss31,
} from './cvss-v31.ts'
import { settledClassOf } from './judged-lead-class.ts'
import { storedRoundOf } from './leads/stored-sink-outranked-writer.ts'
import { firstDeltaOf, readbackDeltaOf } from './policy-corroboration/readback-delta.ts'
import type { LiveEffectWitness } from './policy-corroboration/thin-wire-effect.ts'
import {
  isAnonymousKisFact,
  leafCarries,
  principalOf,
  requestTextOf,
  responseLeavesOf,
} from './policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1, KisFact } from './replay/kernel-input-snapshot.ts'
import { hydrateKisTenantHierarchy } from './replay/kis-tenant-hierarchy-codec.ts'

const actorOf = (snapshot: KernelInputSnapshotV1, f: KisFact): BoundaryActor => ({
  actorPersona: f.actorPersona,
  actorTenant: principalOf(snapshot, f).tenant,
  actorRole: f.actorRole ?? snapshot.personas.find(p => p.handle === f.actorPersona)?.role ?? null,
})

/** `unauthenticated` only where the broker attested at egress that the request carried no account. */
function actorTierOf(snapshot: KernelInputSnapshotV1, probe: KisFact): Tier2CvssFacts['actorTier'] {
  if (isAnonymousKisFact(snapshot, probe)) {
    const { armIdentity: arm } = probe
    return arm?.kind === 'attested' && arm.principal.kind === 'anonymous'
      ? 'unauthenticated'
      : 'unattested'
  }
  if (probe.actorPersona === null) return 'unattested'
  const actor = actorOf(snapshot, probe)
  const role = canonicalRole(actor.actorRole)
  return role === 'admin' || role === 'owner' || holdsPlatformScope(actor)
    ? 'high_privilege'
    : 'low_privilege'
}

/** `handle` belongs to another tenant than the prober's (`sealedTenant`, else its persona row's). */
function isOfForeignTenant(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  handle: string,
  sealedTenant: string | null,
): boolean {
  const row = snapshot.personas.find(p => p.handle === handle)
  const owner = {
    actorPersona: handle,
    actorTenant: sealedTenant ?? row?.tenantRef ?? null,
    actorRole: row?.role ?? null,
  }
  const claim = { sameTenantPeer: 'not_claimed' } as const
  const hierarchy = hydrateKisTenantHierarchy(snapshot.claims)
  const prober = actorOf(snapshot, probe)
  return assessTenantBoundaryRelation(owner, prober, claim, hierarchy).kind === 'cross_tenant'
}

/**
 * `f` was served a host mint its request never sent and that only principals of other tenants than the prober's hold. A
 * tenant above the owner's, or one the host never named, is no crossing.
 */
function showsForeignTenantMint(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  f: KisFact,
): boolean {
  const shown = responseLeavesOf(f)
  if (shown.kind !== 'json' && shown.kind !== 'markup') return false
  const sent = requestTextOf(f)
  const isForeign = ({ ownerPersona, ownerTenant }: (typeof snapshot.canaries)[number]) =>
    isOfForeignTenant(snapshot, probe, ownerPersona, ownerTenant ?? null)
  return [...Map.groupBy(snapshot.canaries, c => c.value)].some(
    ([mint, holders]) =>
      mint !== '' &&
      !sent.includes(mint.toLowerCase()) &&
      leafCarries(shown.leaves, mint) &&
      holders.every(isForeign),
  )
}

/** The effect itself reached another tenant's record: the served body, or the state a read showed before the write. */
function isCrossTenant(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  effect: LiveEffectWitness,
): boolean {
  switch (effect.kind) {
    case 'disclosure':
      return showsForeignTenantMint(snapshot, probe, probe)
    case 'state_delta':
    // A gain may refine a state delta (`withAuthorityGain`): the capsule still holds what the write changed, if anything.
    case 'authority_gain':
      return firstDeltaOf(snapshot, probe, f => showsForeignTenantMint(snapshot, probe, f)) !== null
    case 'credential_takeover':
      return isOfForeignTenant(snapshot, probe, effect.targetPersona, null)
    case 'minted_credential_reach':
      return isOfForeignTenant(snapshot, probe, reachedPersonaOf(effect.counterparty), null)
    case 'accepted_write':
    case 'cross_site_redirect_open':
      // No recorded state shows whose record it reached.
      return false
    case 'stored_sink_execution':
      return storedWriterFactsOf(snapshot).crossTenant
    default:
      return assertNever(effect, 'LiveEffectWitness')
  }
}

/** The judged attempt, as recorded. */
export interface JudgedAttempt {
  readonly vulnClass: string
  readonly method: string
  readonly effect: LiveEffectWitness
  readonly effectDataClass: Tier2CvssFacts['effectDataClass']
  /** `null`: the attempt cannot be read back, so its actor and tenancy are unattested. */
  readonly snapshot: KernelInputSnapshotV1 | null
}

/**
 * A disclosure changed nothing, whichever verb served it (a search or a query sent over `POST`), and nobody saw an accepted
 * write change anything, so it is graded no higher. Neither did an issued
 * credential that only a read rode, unless a readback shows that the request which issued it changed something itself.
 */
function changedNothing(
  snapshot: KernelInputSnapshotV1 | null,
  probe: KisFact | undefined,
  effect: LiveEffectWitness,
): boolean {
  if (effect.kind === 'disclosure' || effect.kind === 'accepted_write') return true
  if (effect.kind !== 'minted_credential_reach') return false
  if (effect.counterparty.kind === 'record_changed') return false
  return snapshot === null || probe === undefined || readbackDeltaOf(snapshot, probe) === null
}

/**
 * The actor of a stored script is whoever sent the write that planted it, never the viewer whose page load is the probe. An
 * account of no declared privilege stays unattested, whatever role its persona row names. A visitor without an account
 * belongs to no tenant, so reaching one crosses none.
 */
function storedWriterFactsOf(
  snapshot: KernelInputSnapshotV1 | null,
): Pick<Tier2CvssFacts, 'actorTier' | 'crossTenant'> {
  const round = snapshot === null ? null : storedRoundOf(snapshot)
  if (snapshot === null || round === null) return { actorTier: 'unattested', crossTenant: false }
  const { writer, write, view } = round
  return {
    actorTier: writer === 'undeclared' ? 'unattested' : actorTierOf(snapshot, write),
    crossTenant:
      view.actorPersona !== null &&
      !isAnonymousKisFact(snapshot, view) &&
      isOfForeignTenant(snapshot, write, view.actorPersona, view.actorTenant ?? null),
  }
}

function tier2CvssFactsOf(
  { method, effect, effectDataClass, snapshot }: JudgedAttempt,
  vulnClass: string,
): Tier2CvssFacts {
  const base = { vulnClass, effectDataClass }
  if (effect.kind === 'stored_sink_execution')
    return { ...base, method: 'POST', ...storedWriterFactsOf(snapshot) }
  // The attacker is another site's page, which holds no account of the application: no tier, and no tenant to cross.
  if (effect.kind === 'cross_site_redirect_open')
    return { ...base, method, actorTier: 'unattested', crossTenant: false }
  const probe = snapshot?.facts.find(f => f.exchangeId === effect.probeExchangeId)
  const isAttested = snapshot !== null && probe !== undefined
  return {
    ...base,
    method: changedNothing(snapshot, probe, effect) ? 'GET' : method,
    actorTier: isAttested ? actorTierOf(snapshot, probe) : 'unattested',
    crossTenant: isAttested && isCrossTenant(snapshot, probe, effect),
  }
}

const atMostLow = (impact: CvssV31Impact): CvssV31Impact => (impact === 'H' ? 'L' : impact)

/**
 * The grade of a write that was only accepted. Some class profiles state full impact whatever the method, but nobody saw this
 * request change, disclose or disrupt anything, so none of its three impacts is graded above low.
 */
function unwitnessedImpactOf(grade: Tier2VerifiedCvss31): Tier2VerifiedCvss31 {
  const { C, I, A } = grade.components
  const components: CvssV31Components = {
    ...grade.components,
    ...{ C: atMostLow(C), I: atMostLow(I), A: atMostLow(A) },
  }
  const score = cvssV31BaseScore(components)
  const vector = cvssV31Vector(components)
  return { ...grade, components, score, vector, severity: cvssV31Severity(score) }
}

/** The advisory CVSS v3.1 grade of a judged attempt; `null`: its class has no calibrated profile. */
export function tier2CvssOf(attempt: JudgedAttempt): Tier2VerifiedCvss31 | null {
  const settled = settledClassOf(attempt.vulnClass)
  if (settled === null) return null
  const grade = deriveTier2VerifiedCvss31(tier2CvssFactsOf(attempt, settled))
  return grade !== null && attempt.effect.kind === 'accepted_write'
    ? unwitnessedImpactOf(grade)
    : grade
}
