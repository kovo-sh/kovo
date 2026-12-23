/**
 * Producer-side copy of a kernel-confirmed finding (C27 W1 CVSS cut-over, layer `verify`).
 *
 * `FindingSink.confirm` is the ONE severity / CVSS v3.1 writer: it calibrates every confirmed outcome through
 * `confirmedCvssOf` (below) over the host-verified receipt. Producers still owe a schema-valid `severity` on the replay
 * spec and finding copy they hand the sink; they read it here, from the SAME engine over the SAME receipt provenance
 * (verified class, terminal method, host-custody `actorTier` / `requiredRole` / `resourceTenant`, host-custody
 * `secret_disclosed`), so a persisted replay spec never disagrees with its finding row and no producer hardcodes,
 * guesses, or trusts a worker band. Only a host-custody receipt attesting an anonymous actor scores `PR:N`; missing or
 * ambiguous actor provenance scores `PR:L` (fail-closed against over-claiming Critical). Only a host-custody receipt's
 * `resourceTenant` (a host-sealed cross-tenant confirmation, `kernelCustodyTenancyOf`) changes scope; a worker-asserted
 * tenant never raises a score. A kernel-confirmed composite chain grades through the pure host `gradeComposite`
 * (`composite-grade.ts`).
 */
import type { Finding, HttpMethod } from '../../domain.ts'
import type { RoleName } from '../oracle-invariants.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import { assertNever } from '../run-status.ts'
import { gradeComposite, type CompositeGradeInput } from './composite-grade.ts'
import type { PersonaPairing } from './coding-prove/oracle-spec-persona-preamble.ts'
import { deriveVerifiedCvss31, type CvssActorTier, type VerifiedCvss31 } from './cvss-v31.ts'

/** Band of a confirmed class with no registered CVSS v3.1 profile; the sink keeps it and attaches no score. */
export const UNCALIBRATED_CONFIRMED_SEVERITY: Finding['severity'] = 'medium'

type ReceiptProvenance = Partial<
  Pick<
    ReplayProofReceiptRow['receipt'],
    'target' | 'requiredRole' | 'resourceTenant' | 'oracleEvents' | 'actorTier'
  >
>

/** A single-operation confirmation, scored from its verified receipt class, terminal method and actor provenance. */
interface SingleHopSeverityInput {
  readonly kind: 'single_hop'
  /** Outcome class (the receipt's verified class wins, exactly as in `FindingSink.confirm`). */
  readonly vulnClass: string
  /** Confirmed terminal method; absent when the producer claims no state-changing effect (scored as a read). */
  readonly method?: string
  readonly receipt?: {
    readonly receipt?: ReceiptProvenance
    readonly verification?: Partial<
      Pick<ReplayProofReceiptRow['verification'], 'confirmed' | 'vulnClass'>
    >
  }
  /**
   * Host-built receipt (kernel / matrix custody): only then may its `secret_disclosed` event mark sensitive data, its
   * `resourceTenant` mark a cross-tenant effect, or its `actorTier: 'unauthenticated'` score `PR:N`.
   */
  readonly hostCustody: boolean
}

/** A kernel-confirmed composite chain: scored only by `gradeComposite` over its host facts (never single-hop). */
interface CompositeSeverityInput {
  readonly kind: 'composite'
  readonly composite: CompositeGradeInput
}

/**
 * What a confirmed outcome is graded as: a single operation or a kernel-confirmed composite chain. Required
 * discriminant, no default: a producer always names the arm, so a composite chain can never fall back to single-hop
 * scoring (which grades the chain's terminal alone, one band high).
 */
export type ConfirmedSeverityInput = SingleHopSeverityInput | CompositeSeverityInput

/**
 * CVSS actor tier of a confirmed receipt. Only a host-custody receipt attesting an anonymous actor (and binding no
 * role or tenant) is `unauthenticated`; a host-attested high tier is `high_privilege` (it can only lower a score);
 * every other or missing provenance is `low_privilege`.
 */
function receiptActorTier(provenance: ReceiptProvenance, hostCustody: boolean): CvssActorTier {
  const tier = provenance.actorTier
  switch (tier) {
    case 'unauthenticated':
      return hostCustody && !provenance.requiredRole && !provenance.resourceTenant
        ? 'unauthenticated'
        : 'low_privilege'
    case 'high_privilege':
      return 'high_privilege'
    case 'low_privilege':
    case 'unattested':
    case undefined:
      return 'low_privilege'
    default:
      return assertNever(tier, 'receipt actor tier')
  }
}

/** Deterministic CVSS v3.1 of a confirmed outcome, or `null` when its verified class has no calibrated profile. */
export function confirmedCvssOf(input: ConfirmedSeverityInput): VerifiedCvss31 | null {
  switch (input.kind) {
    case 'composite': {
      const grade = gradeComposite(input.composite)
      return grade.kind === 'not_critical' && grade.veto.kind === 'terminal_uncalibrated'
        ? null
        : grade.vector
    }
    case 'single_hop':
      return singleHopCvssOf(input)
    default:
      return assertNever(input, 'confirmed severity input')
  }
}

/**
 * Single-hop CVSS of a confirmed receipt. Scope and data class rise only on host-sealed facts of a confirmed host-custody
 * receipt: its `resourceTenant` (the owning tenant of a host-sealed cross-tenant confirmation) changes scope, and the
 * owning tenant's records reachable across that missing tenant boundary are its sensitive data (`C:H` read / `I:H`
 * write, the impacted component being the other tenant's authority); a `secret_disclosed` event marks sensitive data.
 */
function singleHopCvssOf(input: SingleHopSeverityInput): VerifiedCvss31 | null {
  const provenance: ReceiptProvenance = input.receipt?.receipt ?? {}
  const verification = input.receipt?.verification
  const hostSealed = input.hostCustody && verification?.confirmed === true
  const crossTenant = hostSealed && Boolean(provenance.resourceTenant)
  const sensitive =
    hostSealed && (crossTenant || (provenance.oracleEvents ?? []).includes('secret_disclosed'))
  return deriveVerifiedCvss31({
    vulnClass: verification?.vulnClass || input.vulnClass,
    method: provenance.target?.method || input.method || 'GET',
    actorTier: receiptActorTier(provenance, input.hostCustody),
    crossTenant,
    ...(sensitive ? { effectDataClass: 'sensitive' as const } : {}),
  })
}

/** Severity band a producer hands `FindingSink.confirm` (identical to the band the sink calibrates). */
export function calibratedConfirmedSeverity(input: ConfirmedSeverityInput): Finding['severity'] {
  return confirmedCvssOf(input)?.severity ?? UNCALIBRATED_CONFIRMED_SEVERITY
}

/**
 * Host-resolved actor of the confirming probe exchange (fact-log persona provenance, never worker prose):
 *   - `anonymous`: the fact log proves zero actor, ambient, or wire credential (persists `actorTier:
 *     'unauthenticated'`, the ONLY actor `confirmedCvssOf` scores `PR:N`);
 *   - `attested`: a host-resolved privilege, persisted as `requiredRole` + its tier (`viewer` / `member` -> `PR:L`,
 *     `admin` / `owner` -> `PR:H`);
 *   - `unattested`: ambiguous or missing provenance (persists `actorTier: 'unattested'`, scored `PR:L`).
 */
export type KernelCustodyActor =
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'attested'; readonly privilege: RoleName }
  | { readonly kind: 'unattested' }

/**
 * Host-sealed tenancy of a kernel custody verdict:
 *   - `cross_tenant`: the kernel confirmed a route whose persona premise is two tenants (`personas: 'cross_tenant'`),
 *     and the fact log binds the decisive probe's actor to one tenant and every other tenant-bound cited exchange to
 *     exactly one other tenant, the owning tenant (`principal_b`) of the confirmed resource;
 *   - `not_crossed`: same-tenant, unrouted, single-tenant, or ambiguous (several foreign tenants, no decisive probe
 *     tenant) — never scored as a tenant crossing.
 */
export type KernelCustodyTenancy =
  | { readonly kind: 'cross_tenant'; readonly ownerTenant: string }
  | { readonly kind: 'not_crossed' }

/** Host facts a kernel producer resolves its custody tenancy from (fact-log tenant bindings, never worker prose). */
export interface KernelCustodyTenancyFacts {
  /** The confirming route's declared persona pairing; `null` for an oracle outside the route table. */
  readonly pairing: PersonaPairing | null
  /** Fact-log tenant of the decisive probe exchange; `null` when unbound or no decisive probe was attributed. */
  readonly probeTenant: string | null
  /** Fact-log tenants of every cited exchange (`null` where the host bound none). */
  readonly citedTenants: readonly (string | null)[]
}

const NOT_CROSSED: KernelCustodyTenancy = Object.freeze({ kind: 'not_crossed' })

/** Resolve a kernel custody verdict's tenancy from host facts; any ambiguity fails closed to `not_crossed`. */
export function kernelCustodyTenancyOf(facts: KernelCustodyTenancyFacts): KernelCustodyTenancy {
  const { pairing, probeTenant } = facts
  if (pairing !== 'cross_tenant' || !probeTenant) return NOT_CROSSED
  const foreign = new Set(
    facts.citedTenants.filter((t): t is string => Boolean(t) && t !== probeTenant),
  )
  const [ownerTenant] = foreign
  return foreign.size === 1 && ownerTenant ? { kind: 'cross_tenant', ownerTenant } : NOT_CROSSED
}

/** Host custody verdict of one confirmed operation, as a kernel producer records it. */
export interface KernelCustodyReceiptInput {
  readonly vulnClass: string
  readonly target: ReplayProofReceiptRow['receipt']['target']
  readonly exchangeIds: readonly string[]
  /** Host-recorded OOB callback events the kernel cited (empty only when the confirmation cited none). */
  readonly oobEventIds: readonly string[]
  readonly actor: KernelCustodyActor
  /** Host-sealed tenancy of the verdict (`kernelCustodyTenancyOf`); `cross_tenant` persists `resourceTenant`. */
  readonly tenancy: KernelCustodyTenancy
  readonly confirmed: boolean
  readonly rule: string
  /** Redacted kernel reason (also the receipt's claimed delta). */
  readonly reason: string
  readonly observed: string
}

/** Host-built receipt row of a kernel custody verdict (no browser custody; expected outcome `confirmed`). */
export function kernelCustodyReceiptRow(input: KernelCustodyReceiptInput): ReplayProofReceiptRow {
  const { vulnClass, reason } = input
  return {
    receipt: {
      vulnClass,
      target: input.target,
      exchangeIds: [...input.exchangeIds],
      oobEventIds: [...input.oobEventIds],
      browserTraceIds: [],
      claimedDelta: reason,
      ...custodyProvenance(input.actor, input.tenancy),
    },
    verification: {
      confirmed: input.confirmed,
      vulnClass,
      rule: input.rule,
      reason,
      observed: input.observed,
      expected: 'confirmed',
    },
  }
}

/** Exhaustive host role -> CVSS actor tier. */
function privilegeTierOf(role: RoleName): 'low_privilege' | 'high_privilege' {
  switch (role) {
    case 'viewer':
    case 'member':
      return 'low_privilege'
    case 'admin':
    case 'owner':
      return 'high_privilege'
    default:
      return assertNever(role, 'kernel custody privilege')
  }
}

/**
 * Actor / tenant provenance of a custody verdict. A host-sealed cross-tenant confirmation scores `PR` against the
 * owning tenant: the actor holds no role there (its role in its own tenant is irrelevant), only an authenticated
 * account, so it persists `low_privilege` with the owning `resourceTenant` and no `requiredRole`.
 */
function custodyProvenance(
  actor: KernelCustodyActor,
  tenancy: KernelCustodyTenancy,
): Pick<ReplayProofReceiptRow['receipt'], 'requiredRole' | 'actorTier' | 'resourceTenant'> {
  switch (tenancy.kind) {
    case 'cross_tenant':
      return { actorTier: 'low_privilege', resourceTenant: tenancy.ownerTenant }
    case 'not_crossed':
      return custodyActorProvenance(actor)
    default:
      return assertNever(tenancy, 'kernel custody tenancy')
  }
}

function custodyActorProvenance(
  actor: KernelCustodyActor,
): Pick<ReplayProofReceiptRow['receipt'], 'requiredRole' | 'actorTier'> {
  switch (actor.kind) {
    case 'anonymous':
      return { actorTier: 'unauthenticated' }
    case 'attested':
      return { requiredRole: actor.privilege, actorTier: privilegeTierOf(actor.privilege) }
    case 'unattested':
      return { actorTier: 'unattested' }
    default:
      return assertNever(actor, 'kernel custody actor')
  }
}

/** Copy of a confirmed single-operation proof (the probe plus its same-request control replay step). */
export interface ConfirmedProbeSpecInput {
  readonly origin: string
  readonly method: HttpMethod
  readonly pathAndQuery: string
  readonly stepDescription: string
  readonly title: string
  readonly category: DeclarativeReplaySpec['category']
  readonly cwe: string
  readonly severity: Finding['severity']
  readonly severityRationale: string
  readonly impact: string
  readonly remediation: string
  readonly recheckInstructions: string
}

/** Two-step `http_chain` replay spec of a host-confirmed single-operation proof (shared by kernel custody producers). */
export function buildConfirmedProbeReplaySpec(
  input: ConfirmedProbeSpecInput,
): DeclarativeReplaySpec {
  const { origin, method, pathAndQuery } = input
  const step = {
    id: 'proof_1',
    role: 'probe' as const,
    description: input.stepDescription,
    request: { origin, method, pathAndQuery, followRedirects: false },
  }
  return {
    version: 1,
    kind: 'http_chain',
    spaCatchallControl: false,
    origin,
    title: input.title,
    category: input.category,
    cwe: input.cwe,
    severity: input.severity,
    severityRationale: input.severityRationale,
    impact: input.impact,
    remediation: input.remediation,
    recheckInstructions: input.recheckInstructions,
    steps: [step, { ...step, id: 'proof_2', role: 'control' as const }],
  }
}
