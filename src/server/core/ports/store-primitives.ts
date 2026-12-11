/**
 * Pure persistence primitives shared by `core/dedup/finding-codec.ts` and the storage layer:
 * the confirmed-finding verification-class invariant, pagination normalization, and tolerant
 * JSON decoding. Living in `core` keeps `core -> storage` imports at zero (C15-1D); the storage
 * layer (`storage/store-session.ts`) re-exports these for its existing importers.
 */
import type { Finding } from '../../../domain.ts'
import type { FindingVerificationClass } from '../../../report-summary.ts'

/**
 * Hard verification invariant: a persisted finding may only be `confirmed` when its
 * verification class is `runtime_confirmed`. Static-only proof belongs in the advisory bucket.
 */
export function assertConfirmedVerificationClass(
  status: Finding['status'],
  verificationClass: FindingVerificationClass,
): void {
  if (status === 'confirmed' && verificationClass !== 'runtime_confirmed') {
    throw new Error(
      `Invariant: confirmed findings require verification_class='runtime_confirmed' (got '${verificationClass}').`,
    )
  }
}

/**
 * Durable OOB-subscription ids a persisted replay spec is structurally bound to: top-level `oobSubscriptionId` or
 * `recipe.args.oobSubscriptionId` / `recipe.args.subscriptionId`. The same binding the late-callback promotion
 * (`findOobMatchingReplaySpec`) matches on, so a `pending_oob` finding is exactly one a later relay promotion can
 * still confirm. Field-shaped only — never inferred from prose.
 */
export function replaySpecOobSubscriptionIds(spec: unknown): string[] {
  if (!spec || typeof spec !== 'object') return []
  const record = spec as Record<string, unknown>
  const recipe = record.recipe
  const args =
    recipe && typeof recipe === 'object' ? (recipe as { args?: unknown }).args : undefined
  const argRecord = args && typeof args === 'object' ? (args as Record<string, unknown>) : {}
  const ids = [record.oobSubscriptionId, argRecord.oobSubscriptionId, argRecord.subscriptionId]
  return [...new Set(ids.filter((id): id is string => typeof id === 'string' && id.length > 0))]
}

/**
 * Derive the persisted verification class from a finding status, the caller's structured `requested` class, and the
 * durable OOB-subscription ids bound to the finding's replay spec (`replaySpecOobSubscriptionIds`). An unresolved
 * finding with such a binding persists as `pending_oob` unless the caller requested a class explicitly.
 */
export function verificationClassForFinding(
  finding: Pick<Finding, 'status'> & Pick<Partial<Finding>, 'verificationTier'>,
  requested: FindingVerificationClass | undefined,
  oobSubscriptionIds: readonly string[],
): FindingVerificationClass {
  if (finding.status === 'confirmed') {
    if (requested !== undefined && requested !== 'runtime_confirmed') {
      assertConfirmedVerificationClass(finding.status, requested)
    }
    if (finding.verificationTier === 'static_verified') {
      throw new Error(
        "Invariant: a static_verified finding must persist with status='static_verified' and verification_class='static_advisory', never as confirmed.",
      )
    }
    return 'runtime_confirmed'
  }
  if (finding.status === 'static_verified') return 'static_advisory'
  if (finding.status === 'dismissed') return 'dismissed'
  return requested ?? (oobSubscriptionIds.length > 0 ? 'pending_oob' : 'open_proof_gap')
}

/** Explicit limits are honored (never silently capped); non-finite input falls back. */
export function resolvePageLimit(value: number | undefined, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback
  return Math.max(1, Math.round(value))
}

export function resolvePageOffset(value: number | undefined): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) return 0
  return Math.round(value)
}

/** Safe JSON parse helper that returns `fallback` on malformed payloads. */
export function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T
  } catch {
    return fallback
  }
}
