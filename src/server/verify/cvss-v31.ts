/**
 * Deterministic CVSS v3.1 calibrator for kernel-confirmed findings (C27-E01, layer `verify`). Zero LLM self-grading:
 * the base vector is a pure function of host-verified facts only —
 *   - the kernel-verified vulnerability class (canonicalized through `src/vuln-taxonomy.ts`);
 *   - the confirmed terminal's HTTP method (read vs. state-changing effect);
 *   - the host-attested actor tier (`CvssActorTier`: `unauthenticated` => `PR:N`, `low_privilege` => `PR:L`,
 *     `high_privilege` => `PR:H`; callers map unattested provenance to `low_privilege`, never to `PR:N`);
 *   - receipt tenant provenance (`resourceTenant` => the effect crossed a tenant authority, `S:C` on tenancy classes);
 *   - the confirmed effect's data class (`sensitive` / `metadata`), taken from typed host provenance
 *     (`effectDataClass`) when `FindingSink` derives it from a host-custody receipt, else from the registered
 *     taxonomy alias the kernel verified (`CLASS_DATA_DEFAULTS`, an exact-key table). No English word-list matching ever runs over the class label.
 * Worker-asserted provenance fields can only LOWER a score (PR:N -> PR:L / PR:H), so they never inflate severity.
 * Unmapped classes return `null`: the finding keeps its producer severity and stays visibly uncalibrated.
 *
 * A Tier 2 Live Verified row is scored by the same profiles (`deriveTier2VerifiedCvss31`), as advisory impact only.
 */
import {
  cvssV31BaseScore,
  cvssV31Severity,
  cvssV31Vector,
  type CvssV31Components,
  type CvssV31Severity,
  type EffectDataClass,
} from '../../shared/cvss-v31.ts'
import { lookupVulnTaxonomy, vulnTaxonomyKey } from '../../vuln-taxonomy.ts'
import { isReplaySafeReadMethod } from '../core/http/method-semantics.ts'
import { assertNever } from '../run-status.ts'

export type { EffectDataClass }

/**
 * Privilege tier of the confirming actor (CVSS `PR`). Only a host-attested anonymous actor (the fact log proves no
 * actor, ambient, or wire credential) is `unauthenticated`; ambiguous or missing provenance is `low_privilege`.
 */
export type CvssActorTier = 'unauthenticated' | 'low_privilege' | 'high_privilege'

/** Exhaustive `CvssActorTier` -> CVSS v3.1 `PR` mapping. */
export function privilegeRequiredOf(tier: CvssActorTier): CvssV31Components['PR'] {
  switch (tier) {
    case 'unauthenticated':
      return 'N'
    case 'low_privilege':
      return 'L'
    case 'high_privilege':
      return 'H'
    default:
      return assertNever(tier, 'CvssActorTier')
  }
}

export interface VerifiedCvssInput {
  /** Kernel-verified vulnerability class (receipt `verification.vulnClass`, else the outcome class). */
  readonly vulnClass: string
  /** HTTP method of the confirmed terminal operation. */
  readonly method: string
  /** Host-attested privilege tier of the confirming actor (`PR`). */
  readonly actorTier: CvssActorTier
  /** Receipt provenance: the confirmed effect landed on a resource of another tenant. */
  readonly crossTenant: boolean
  /** Typed host provenance: structural data class derived from the host-custody receipt (overrides the class default). */
  readonly effectDataClass?: EffectDataClass
}

export interface VerifiedCvss31 {
  readonly score: number
  readonly vector: string
  readonly components: CvssV31Components
  readonly severity: CvssV31Severity
}

interface ProfileContext {
  readonly write: boolean
  /** The effect's data class is sensitive (secrets, credentials, financial fields). */
  readonly sensitive: boolean
  readonly actorTier: CvssActorTier
  readonly crossTenant: boolean
}

type Profile = (ctx: ProfileContext) => Partial<CvssV31Components>

const BASE: CvssV31Components = {
  AV: 'N',
  AC: 'L',
  PR: 'N',
  UI: 'N',
  S: 'U',
  C: 'N',
  I: 'N',
  A: 'N',
}

const providedPrivilege = (ctx: ProfileContext): CvssV31Components['PR'] =>
  privilegeRequiredOf(ctx.actorTier)
/** Classes that only confirm for an authenticated actor: at least `PR:L`, `PR:H` for a host-attested high tier. */
const authPrivilege = (ctx: ProfileContext): CvssV31Components['PR'] =>
  ctx.actorTier === 'high_privilege' ? 'H' : 'L'
const sensitiveOr = (ctx: ProfileContext, low: 'N' | 'L'): 'N' | 'L' | 'H' =>
  ctx.sensitive ? 'H' : low

/** Object/tenant authorization: read discloses (C), write mutates (I). */
const tenancyProfile: Profile = ctx => {
  const scope = ctx.crossTenant ? 'C' : 'U'
  if (ctx.write) return { PR: authPrivilege(ctx), S: scope, I: sensitiveOr(ctx, 'L') }
  return { PR: authPrivilege(ctx), S: scope, C: sensitiveOr(ctx, 'L') }
}

const codeExecution: Profile = ctx => ({ PR: providedPrivilege(ctx), C: 'H', I: 'H', A: 'H' })
const preAuthTakeover: Profile = () => ({ C: 'H', I: 'H' })
/** Account takeover: PR from the host-attested actor tier (`auth_state_machine`; only attested anonymous is PR:N). */
const accountTakeover: Profile = ctx => ({ PR: providedPrivilege(ctx), C: 'H', I: 'H' })
const userInteractionCrossOrigin: Profile = () => ({ UI: 'R', S: 'C', C: 'L', I: 'L' })
const hardeningGap: Profile = () => ({ AC: 'H', UI: 'R', C: 'L' })
/** A forged cross-site request the victim's visit carries (UI:R) changes state as the victim. */
const crossSiteForgery: Profile = ctx => ({ UI: 'R', I: sensitiveOr(ctx, 'L') })
/** A cross-origin page reads the victim's credentialed response once the victim visits it (UI:R). */
const crossOriginRead: Profile = ctx => ({ UI: 'R', C: sensitiveOr(ctx, 'L') })

/** Canonical taxonomy id -> deterministic base-metric profile (overrides on top of `BASE`). */
const CLASS_PROFILES: Readonly<Record<string, Profile>> = {
  command_injection: codeExecution,
  ssti: codeExecution,
  deserialization: codeExecution,
  sqli: ctx => ({ PR: providedPrivilege(ctx), C: 'H', I: 'H', A: 'H' }),
  nosqli: ctx => ({ PR: providedPrivilege(ctx), C: 'H', I: 'H' }),
  injection: ctx => ({ PR: providedPrivilege(ctx), C: 'L', I: 'L' }),
  xxe: ctx => ({ PR: providedPrivilege(ctx), C: 'H' }),
  path_traversal: ctx =>
    ctx.write
      ? { PR: providedPrivilege(ctx), I: 'H', A: 'H' }
      : { PR: providedPrivilege(ctx), C: 'H' },
  // Cross-principal archive download only (self-download never confirms): the authenticated planter (PR:L) needs the
  // owner to unpack (UI:R); escaped entries overwrite files on the owner's host (S:C, I:H/A:H as for traversal writes).
  archive_entry_traversal: ctx => ({ PR: authPrivilege(ctx), UI: 'R', S: 'C', I: 'H', A: 'H' }),
  ssrf: ctx => ({ PR: providedPrivilege(ctx), S: 'C', C: 'H' }),
  prototype_pollution: ctx => ({ PR: providedPrivilege(ctx), C: 'L', I: 'L', A: 'L' }),
  xss: ctx => ({
    PR: ctx.write ? providedPrivilege(ctx) : 'N',
    UI: 'R',
    S: 'C',
    C: sensitiveOr(ctx, 'L'),
    I: 'L',
  }),
  postmessage: userInteractionCrossOrigin,
  open_redirect: userInteractionCrossOrigin,
  subdomain_takeover: userInteractionCrossOrigin,
  csrf: crossSiteForgery,
  // A cross-site SSO callback signs the victim's browser into the attacker's account (victim visit: UI:R).
  sso_login_csrf: crossSiteForgery,
  // A leaked SSO artifact redeems with no attacker account (PR:N) once the victim completes sign-in (UI:R): takeover.
  sso_credential_leak: () => ({ UI: 'R', C: 'H', I: 'H' }),
  cors_misconfiguration: crossOriginRead,
  cors_credentialed_read: crossOriginRead,
  security_headers: hardeningGap,
  cookie_flags: hardeningGap,
  transport_crypto: hardeningGap,
  info_disclosure: ctx => ({ PR: providedPrivilege(ctx), C: sensitiveOr(ctx, 'L') }),
  bola: tenancyProfile,
  dual_tenant_abac: tenancyProfile,
  cross_tenant_data_access: tenancyProfile,
  bfla: ctx =>
    ctx.write
      ? { PR: authPrivilege(ctx), C: 'H', I: 'H' }
      : { PR: authPrivilege(ctx), C: sensitiveOr(ctx, 'L') },
  mass_assignment: ctx =>
    ctx.sensitive
      ? { PR: authPrivilege(ctx), C: 'H', I: 'H' }
      : { PR: authPrivilege(ctx), S: ctx.crossTenant ? 'C' : 'U', I: 'L' },
  auth_bypass: accountTakeover,
  jwt_forgery: preAuthTakeover,
  password_recovery: preAuthTakeover,
  missing_authentication: ctx =>
    ctx.write ? { I: sensitiveOr(ctx, 'L') } : { C: sensitiveOr(ctx, 'L') },
  cryptographic_scope_replay: ctx => ({ PR: authPrivilege(ctx), C: 'H', I: 'H' }),
  temporal_revocation: ctx => ({ AC: 'H', PR: authPrivilege(ctx), C: 'H', I: 'H' }),
  // Ends another user's live session (session state changed, access interrupted) and gives the actor no access: Medium. The
  // kernel confirms only an anonymous or non-elevated actor.
  forced_session_invalidation: ctx => ({ PR: providedPrivilege(ctx), I: 'L', A: 'L' }),
  webhook_forgery: () => ({ I: 'H' }),
  race_condition: ctx => ({ AC: 'H', PR: authPrivilege(ctx), I: 'H' }),
  price_tampering: ctx => ({ PR: authPrivilege(ctx), I: 'H' }),
  business_logic: ctx => ({ PR: authPrivilege(ctx), I: 'L' }),
  signed_url_upload_policy: ctx => ({ PR: authPrivilege(ctx), I: 'H' }),
  xff_ratelimit_bypass: () => ({ C: 'L' }),
  dos: () => ({ A: 'H' }),
  cross_surface_pivot: ctx => ({ PR: authPrivilege(ctx), S: 'C', C: 'H' }),
  parser_cache_differential: () => ({ AC: 'H', C: 'L', I: 'L' }),
  prompt_injection: ctx => ({ PR: authPrivilege(ctx), C: 'L', I: 'L' }),
}

/**
 * Registered taxonomy aliases (exact normalized keys, see `vulnTaxonomyKey`) whose verified class itself names the
 * effect's data class. Every other registered class defaults to `metadata`.
 */
export const CLASS_DATA_DEFAULTS: Readonly<Record<string, EffectDataClass>> = Object.freeze({
  cross_tenant_secret_read: 'sensitive',
  secret_disclosure: 'sensitive',
  secret_disclosed: 'sensitive',
  secret_leak: 'sensitive',
})

const effectDataClassOf = (input: VerifiedCvssInput): EffectDataClass => {
  if (input.effectDataClass) return input.effectDataClass
  const key = vulnTaxonomyKey(input.vulnClass)
  return (
    (key !== null && Object.hasOwn(CLASS_DATA_DEFAULTS, key) && CLASS_DATA_DEFAULTS[key]) ||
    'metadata'
  )
}

/**
 * Derive the deterministic CVSS v3.1 base vector + score of a kernel-confirmed finding, or `null` when its class has
 * no calibrated profile (the producer severity is then kept unchanged).
 */
export function deriveVerifiedCvss31(input: VerifiedCvssInput): VerifiedCvss31 | null {
  const entry = lookupVulnTaxonomy(input.vulnClass)
  const profile = entry ? CLASS_PROFILES[entry.id] : undefined
  if (!profile) return null
  const ctx: ProfileContext = {
    write: !isReplaySafeReadMethod(input.method),
    sensitive: effectDataClassOf(input) === 'sensitive',
    actorTier: input.actorTier,
    crossTenant: input.crossTenant,
  }
  const components: CvssV31Components = { ...BASE, ...profile(ctx) }
  const score = cvssV31BaseScore(components)
  return {
    score,
    vector: cvssV31Vector(components),
    components,
    severity: cvssV31Severity(score),
  }
}

/** The host-attested wire axes of a Tier 2 Live Verified row; `unattested`: the host recorded nothing that settles one. */
export interface Tier2CvssFacts {
  /** The registered class the row settles as (`judged-lead-class.ts`). */
  readonly vulnClass: string
  readonly method: string
  readonly actorTier: CvssActorTier | 'unattested'
  readonly crossTenant: boolean
  readonly effectDataClass: EffectDataClass | 'unattested'
}

/** A Tier 2 grade, beside the data class it was scored with. */
export interface Tier2VerifiedCvss31 extends VerifiedCvss31 {
  readonly effectDataClass: EffectDataClass
}

/**
 * CVSS v3.1 of a Tier 2 Live Verified row, or `null` when its class has no calibrated profile. Advisory: it never enters a
 * confirmed count or a CI exit code. An unattested axis takes its lower arm: an account was needed (`PR:L`), no tenant was
 * crossed (`S:U`), the data was `metadata` whatever the class name says. A crossing needs an attested signed-in actor, whose
 * role in its own tenant then counts for nothing (`PR:L`), as for a confirmed finding.
 */
export function deriveTier2VerifiedCvss31(facts: Tier2CvssFacts): Tier2VerifiedCvss31 | null {
  const { vulnClass, method } = facts
  const isSignedIn = facts.actorTier !== 'unattested' && facts.actorTier !== 'unauthenticated'
  const crossTenant = facts.crossTenant && isSignedIn
  const actorTier =
    crossTenant || facts.actorTier === 'unattested' ? 'low_privilege' : facts.actorTier
  const effectDataClass =
    facts.effectDataClass === 'unattested' ? 'metadata' : facts.effectDataClass
  const grade = deriveVerifiedCvss31({ vulnClass, method, effectDataClass, actorTier, crossTenant })
  return grade && { ...grade, effectDataClass }
}
