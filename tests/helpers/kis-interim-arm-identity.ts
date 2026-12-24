/**
 * Arm-Identity W1 R3 Part A interim (until Part B teaches the kernel the pre-W1 marker and producers stamp every arm):
 * a stamped KIS capsule reads an arm the live producer left identity-less as `unattested` / `fact_log_unbound`, and an
 * unstamped (pre-W1) one as `legacy_pre_w1`, while the unchanged kernel read the same absent field as legacy (it reads
 * both explicit identities fail-closed). Replay may therefore reject a live confirmation, but only when the capsule
 * carries such an arm; it never confirms a live rejection. Parity checks use this one predicate to admit exactly that
 * fail-closed direction.
 */
import type { KisCausalProofInput } from '../../src/server/verify/replay/kis-causal-capsule.ts'

const INTERIM_ARMS = new Set([
  JSON.stringify({ kind: 'unattested', reason: 'fact_log_unbound' }),
  JSON.stringify({ kind: 'legacy_pre_w1' }),
])

/**
 * The causal request as a post-W1 capsule records it (systemic-7f3a7c1298): every ledger arm carries an explicit
 * identity, and a live arm that carried none reads `unattested` (`fact_log_unbound`), never legacy.
 */
export const recordedAs = (req: KisCausalProofInput): KisCausalProofInput =>
  ({
    ...req,
    ledger: req.ledger.map(e => ({
      ...e,
      armIdentity: e.armIdentity ?? { kind: 'unattested', reason: 'fact_log_unbound' },
    })),
  }) as KisCausalProofInput

/** Whether any arm of the read-back snapshot carries a decoded `fact_log_unbound` or `legacy_pre_w1` identity. */
export function carriesInterimArm(snapshot: unknown): boolean {
  const seen = new Set<object>()
  const walk = (v: unknown): boolean => {
    if (v === null || typeof v !== 'object' || seen.has(v)) return false
    seen.add(v)
    if (Array.isArray(v)) return v.some(walk)
    if (v instanceof Map) return [...v.values()].some(walk)
    const rec = v as Record<string, unknown>
    if ('armIdentity' in rec && INTERIM_ARMS.has(JSON.stringify(rec.armIdentity))) return true
    return Object.values(rec).some(walk)
  }
  return walk(snapshot)
}

/** Replay is at most as permissive as live: equal, or a live confirmation an interim arm rejects (Part A only). */
export function replayAdmitsLive(
  snapshot: unknown,
  replayConfirmed: boolean,
  liveConfirmed: boolean,
): boolean {
  return replayConfirmed === liveConfirmed || (liveConfirmed && carriesInterimArm(snapshot))
}
