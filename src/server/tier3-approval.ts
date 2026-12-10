/**
 * Tier-3 approval bookkeeping: exact-fingerprint single-use grants and burst instance quotas.
 *
 * Extracted from `execution.ts` during the v6 Phase-4 deletion pass. There is deliberately no
 * keyword scan here: environment contracts decide, operator opt-in raises one card, and the exact
 * single-use ledger (or a durable route lease) authorizes the retry.
 */
import {
  buildStateChangeFingerprint,
  computeStateChangeBodyHash,
  STATE_CHANGE_APPROVAL_TTL_MS,
} from './boundary/transport/approval-judge.ts'
import type {
  MultipartRequestKind,
  ScopedStateChangeGrantInput,
  StateChangeApprovalLedger,
  StateChangeFingerprintInput,
} from './boundary/transport/approval-judge.ts'
import type { BoundaryRunRow } from './core/ports/boundary-storage.ts'

/** Upper bound on per-instance grants a single synchronized burst may register (broker caps bursts at 10). */
const MAX_BURST_APPROVAL_INSTANCES = 10

export type BurstApprovalInstances = Map<string, { remaining: number; expiresAt: number }>

/**
 * Register N single-use instances of one exact fingerprint for a synchronized burst. The entry is
 * removed once every instance has been consumed, so instance N+1 always re-escalates.
 */
export function grantBurstInstances(
  instances: BurstApprovalInstances,
  input: ScopedStateChangeGrantInput,
  count: number,
  expiresAt: number,
): void {
  const quota = Math.max(1, Math.min(MAX_BURST_APPROVAL_INSTANCES, Math.floor(count)))
  const key = buildStateChangeFingerprint(input)
  instances.set(key, { remaining: quota, expiresAt })
  if (instances.size > 2048) {
    for (const [candidate, entry] of instances) {
      if (entry.expiresAt <= Date.now()) instances.delete(candidate)
    }
    while (instances.size > 2048) {
      const oldest = instances.keys().next().value
      if (oldest === undefined) break
      instances.delete(oldest)
    }
  }
}

/** Consume one instance of an exact burst fingerprint; expired or exhausted entries never match. */
export function consumeBurstInstance(
  instances: BurstApprovalInstances,
  input: StateChangeFingerprintInput,
  now = Date.now(),
): boolean {
  const key = buildStateChangeFingerprint(input)
  const entry = instances.get(key)
  if (!entry) return false
  if (entry.expiresAt <= now) {
    instances.delete(key)
    return false
  }
  entry.remaining -= 1
  if (entry.remaining <= 0) instances.delete(key)
  return true
}

export interface StateChangeApprovalInput {
  origin: string
  method: string
  pathAndQuery: string
  personaHandle?: string | null
  bodyHash?: string | null
  bodyPreview?: string | null
  headers?: Record<string, string>
  /** Canonical digest of the non-volatile request headers the decision saw (`null` = headerless). */
  headersDigest: string | null
  hasMultipart?: boolean
  multipartKind?: MultipartRequestKind
  hasCompressedBody?: boolean
  hasMethodOverride?: boolean
  isRaceBurst?: boolean
  isRceProof?: boolean
  approvalId?: string
  /** Worker assignment allowed to consume the grant (host-attested `job.assignment.id`). */
  assignmentId: string
  /** Single-use instances covered by this decision (default 1; race bursts may register N). */
  instances?: number
}

/**
 * Register the exact, single-use grant a decision just authorized. The immediate broker retry
 * consumes it only when origin/method/path/persona/body/headers/flag fingerprint and scope revision match.
 *
 * Distinct sibling targets are NEVER granted from a single decision: callers must evaluate and
 * approve each distinct target individually before calling `registerStateChangeGrant`.
 */
export function registerStateChangeGrant(
  ledger: StateChangeApprovalLedger,
  burstInstances: BurstApprovalInstances,
  run: Pick<BoundaryRunRow, 'id' | 'scopeRevision'>,
  input: StateChangeApprovalInput,
): void {
  const primaryBodyHash = input.bodyHash ?? computeStateChangeBodyHash(input.bodyPreview ?? null)
  const expiresAt = Date.now() + STATE_CHANGE_APPROVAL_TTL_MS
  const fingerprint: ScopedStateChangeGrantInput = {
    runId: run.id,
    origin: input.origin,
    method: input.method,
    pathAndQuery: input.pathAndQuery,
    scopeRevision: run.scopeRevision,
    personaHandle: input.personaHandle ?? null,
    bodyHash: primaryBodyHash ?? null,
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    headersDigest: input.headersDigest,
    hasMultipart: Boolean(input.hasMultipart),
    ...(input.multipartKind !== undefined ? { multipartKind: input.multipartKind } : {}),
    ...(input.hasCompressedBody !== undefined ? { hasCompressedBody: input.hasCompressedBody } : {}),
    ...(input.hasMethodOverride !== undefined ? { hasMethodOverride: input.hasMethodOverride } : {}),
    isRaceBurst: Boolean(input.isRaceBurst),
    isRceProof: Boolean(input.isRceProof),
    assignmentId: input.assignmentId,
  }
  const instances = Math.max(1, input.instances ?? 1)
  if (instances > 1) {
    grantBurstInstances(burstInstances, fingerprint, instances, expiresAt)
  } else {
    ledger.grant(fingerprint, { expiresAt, approvalId: input.approvalId })
  }
}
