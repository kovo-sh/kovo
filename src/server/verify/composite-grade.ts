/**
 * Pure host Critical grader of a kernel-confirmed composite chain (c82 W0-G, layer `verify`). Zero LLM self-grading
 * and zero worker prose: the CVSS v3.1 vector is a deterministic function of the kernel verdict plus host persona /
 * tenant facts only (never `claimedImpact`):
 *   - `PR` from the root hop's host-attested `CvssActorTier`;
 *   - `S:C` ONLY when host personas or tenants prove a lower-to-higher crossing on the terminal target;
 *   - `UI:R` whenever the chain includes a browser hop;
 *   - `AC` / `C` / `I` from the terminal class's registered single-hop profile (`deriveVerifiedCvss31`);
 *   - `A:N` unless the host attests availability impact.
 * Archetype evidence bars veto Critical (missing evidence ALWAYS grades `not_critical`, with the unproven scope
 * crossing dropped and C/I capped at `L`): stored markup needs a distinct higher-privilege browser persona, an
 * outbound-fetch chain needs secret readback or a protected state change, an email-write chain needs token delivery,
 * redemption and a session owned by another principal, and query-to-credential needs a distinct principal's
 * credential custody. Browser / OOB terminal contracts must carry their archetype evidence.
 */
import type { CompositeReceiptVerification } from '../core/receipts/receipt-records.ts'
import type { HopSurface } from '../core/receipts/receipt-schemas.ts'
import { assertNever } from '../run-status.ts'
import { resolveTerminalContract } from '../v8-oracle-hydrate.ts'
import {
  cvssV31BaseScore,
  cvssV31Severity,
  cvssV31Vector,
  type CvssV31Components,
} from '../../shared/cvss-v31.ts'
import {
  deriveVerifiedCvss31,
  privilegeRequiredOf,
  type CvssActorTier,
  type EffectDataClass,
  type VerifiedCvss31,
} from './cvss-v31.ts'

export type CvssVector = VerifiedCvss31

/** Host-attested persona of a chain role (fact-log persona identity, tier and tenant binding). */
export interface CompositeHostPersona {
  readonly personaId: string
  readonly tier: CvssActorTier
  /** Host-bound tenant of the persona; `null` when the host bound none. */
  readonly tenant: string | null
}

export type EmailTakeoverEvidence =
  | { readonly stage: 'write_only' }
  | { readonly stage: 'token_delivered' }
  | { readonly stage: 'token_redeemed'; readonly sessionPrincipal: CompositeHostPersona }

/** Host-attested archetype evidence of the chain (what the host observed, never what the worker claimed). */
export type CompositeArchetype =
  | { readonly kind: 'direct' }
  | { readonly kind: 'stored_markup'; readonly executingBrowser: CompositeHostPersona | null }
  | {
      readonly kind: 'outbound_fetch'
      readonly effect: 'callback_only' | 'secret_readback' | 'protected_state_change'
    }
  | { readonly kind: 'email_write'; readonly takeover: EmailTakeoverEvidence }
  | {
      readonly kind: 'query_to_credential'
      readonly credentialPrincipal: CompositeHostPersona | null
    }

export interface CompositeGradeInput {
  /** Kernel composite verdict: only its own `confirmed` and terminal class are read. */
  readonly verification: Pick<CompositeReceiptVerification, 'confirmed' | 'terminalVulnClass'>
  /** Host-recorded surface of every hop in the chain. */
  readonly hopSurfaces: readonly HopSurface[]
  /** Wire method of the terminal hop. */
  readonly terminalMethod: string
  /** Host-derived data class of the terminal effect. */
  readonly terminalDataClass: EffectDataClass
  /** Host-resolved actor of the root hop. */
  readonly attacker: CompositeHostPersona
  /** Host-resolved owner of the terminal target, when the host bound one. */
  readonly terminalOwner: CompositeHostPersona | null
  readonly availability: 'none' | 'attested_high'
  readonly archetype: CompositeArchetype
}

export type ScopeCrossing =
  | {
      readonly kind: 'cross_tenant'
      readonly attackerTenant: string
      readonly victimTenant: string
    }
  | { readonly kind: 'privilege_raise'; readonly from: CvssActorTier; readonly to: CvssActorTier }
  | { readonly kind: 'none' }

export interface CriticalBasis {
  readonly crossing: ScopeCrossing
  readonly archetype: CompositeArchetype['kind']
}

export type CriticalVeto =
  | { readonly kind: 'kernel_unconfirmed' }
  | { readonly kind: 'terminal_uncalibrated'; readonly terminalVulnClass: string }
  | {
      readonly kind: 'terminal_archetype_unattested'
      readonly required: 'stored_markup' | 'outbound_fetch'
    }
  | { readonly kind: 'stored_markup_viewer_unproven' }
  | { readonly kind: 'outbound_fetch_callback_only' }
  | {
      readonly kind: 'email_write_takeover_unproven'
      readonly stage: EmailTakeoverEvidence['stage']
    }
  | { readonly kind: 'credential_principal_not_distinct' }
  | { readonly kind: 'below_critical_band'; readonly score: number }

export type CompositeGrade =
  | { readonly kind: 'critical'; readonly vector: CvssVector; readonly basis: CriticalBasis }
  | { readonly kind: 'not_critical'; readonly vector: CvssVector; readonly veto: CriticalVeto }

function tierRank(tier: CvssActorTier): number {
  switch (tier) {
    case 'unauthenticated':
      return 0
    case 'low_privilege':
      return 1
    case 'high_privilege':
      return 2
    default:
      return assertNever(tier, 'CvssActorTier rank')
  }
}

/** A distinct persona the host attests strictly above `attacker`. */
function isDistinctHigher(attacker: CompositeHostPersona, other: CompositeHostPersona): boolean {
  return other.personaId !== attacker.personaId && tierRank(other.tier) > tierRank(attacker.tier)
}

function scopeCrossingOf(
  attacker: CompositeHostPersona,
  owner: CompositeHostPersona | null,
): ScopeCrossing {
  if (!owner || owner.personaId === attacker.personaId) return { kind: 'none' }
  if (attacker.tenant !== null && owner.tenant !== null && attacker.tenant !== owner.tenant) {
    return { kind: 'cross_tenant', attackerTenant: attacker.tenant, victimTenant: owner.tenant }
  }
  return isDistinctHigher(attacker, owner)
    ? { kind: 'privilege_raise', from: attacker.tier, to: owner.tier }
    : { kind: 'none' }
}

/** Browser / OOB terminal contracts confirm only with their archetype's host evidence attached. */
function requiredArchetypeOf(terminalVulnClass: string): 'stored_markup' | 'outbound_fetch' | null {
  switch (resolveTerminalContract(terminalVulnClass)) {
    case 'browser':
      return 'stored_markup'
    case 'oob':
      return 'outbound_fetch'
    default:
      return null
  }
}

function archetypeVetoOf(
  attacker: CompositeHostPersona,
  archetype: CompositeArchetype,
): CriticalVeto | null {
  switch (archetype.kind) {
    case 'direct':
      return null
    case 'stored_markup': {
      const viewer = archetype.executingBrowser
      return viewer && viewer.tier === 'high_privilege' && isDistinctHigher(attacker, viewer)
        ? null
        : { kind: 'stored_markup_viewer_unproven' }
    }
    case 'outbound_fetch':
      return archetype.effect === 'callback_only' ? { kind: 'outbound_fetch_callback_only' } : null
    case 'email_write': {
      const { takeover } = archetype
      return takeover.stage === 'token_redeemed' &&
        takeover.sessionPrincipal.personaId !== attacker.personaId
        ? null
        : { kind: 'email_write_takeover_unproven', stage: takeover.stage }
    }
    case 'query_to_credential': {
      const principal = archetype.credentialPrincipal
      return principal && principal.personaId !== attacker.personaId
        ? null
        : { kind: 'credential_principal_not_distinct' }
    }
    default:
      return assertNever(archetype, 'CompositeArchetype')
  }
}

function evidenceVetoOf(
  input: CompositeGradeInput,
  terminal: VerifiedCvss31 | null,
): CriticalVeto | null {
  const { verification, archetype } = input
  if (verification.confirmed !== true) return { kind: 'kernel_unconfirmed' }
  if (!terminal) {
    return { kind: 'terminal_uncalibrated', terminalVulnClass: verification.terminalVulnClass }
  }
  const required = requiredArchetypeOf(verification.terminalVulnClass)
  if (required !== null && archetype.kind !== required) {
    return { kind: 'terminal_archetype_unattested', required }
  }
  return archetypeVetoOf(input.attacker, archetype)
}

const capLow = (m: CvssV31Components['C']): CvssV31Components['C'] => (m === 'H' ? 'L' : m)

function vectorOf(components: CvssV31Components): CvssVector {
  const score = cvssV31BaseScore(components)
  return {
    score,
    vector: cvssV31Vector(components),
    components,
    severity: cvssV31Severity(score),
  }
}

/** Grade a kernel-confirmed composite chain as `critical` or `not_critical` from host facts only. */
export function gradeComposite(input: CompositeGradeInput): CompositeGrade {
  const { attacker, archetype } = input
  const crossing = scopeCrossingOf(attacker, input.terminalOwner)
  const terminal = deriveVerifiedCvss31({
    vulnClass: input.verification.terminalVulnClass,
    method: input.terminalMethod,
    actorTier: attacker.tier,
    crossTenant: crossing.kind === 'cross_tenant',
    effectDataClass: input.terminalDataClass,
  })
  const veto = evidenceVetoOf(input, terminal)
  const impact = terminal?.components
  const C = impact?.C ?? 'N'
  const I = impact?.I ?? 'N'
  const components: CvssV31Components = {
    AV: 'N',
    AC: impact?.AC ?? 'L',
    PR: privilegeRequiredOf(attacker.tier),
    UI: input.hopSurfaces.includes('browser') ? 'R' : 'N',
    S: veto || crossing.kind === 'none' ? 'U' : 'C',
    C: veto ? capLow(C) : C,
    I: veto ? capLow(I) : I,
    A: input.availability === 'attested_high' ? 'H' : 'N',
  }
  const vector = vectorOf(components)
  if (veto) return { kind: 'not_critical', vector, veto }
  if (vector.severity !== 'critical') {
    return {
      kind: 'not_critical',
      vector,
      veto: { kind: 'below_critical_band', score: vector.score },
    }
  }
  return { kind: 'critical', vector, basis: { crossing, archetype: archetype.kind } }
}
