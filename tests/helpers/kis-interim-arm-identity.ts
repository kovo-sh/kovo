/**
 * Arm-Identity W1 R3 Part A interim (until Part B teaches the kernel the pre-W1 marker and producers stamp every arm):
 * a stamped KIS capsule reads an arm the live producer left identity-less as `unattested` / `fact_log_unbound`, and an
 * unstamped (pre-W1) one as `legacy_pre_w1`, while the unchanged kernel read the same absent field as legacy (it reads
 * both explicit identities fail-closed). Replay may therefore reject a live confirmation, but only when the capsule
 * carries such an arm; it never confirms a live rejection. Parity checks use this one predicate to admit exactly that
 * fail-closed direction.
 */
import {
  inlineKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KisCausalProofInput } from '../../src/server/verify/replay/kis-causal-capsule.ts'
import { parseKernelInputSnapshot } from './kis-inline-read.ts'

const UNBOUND_ARM = JSON.stringify({ kind: 'unattested', reason: 'fact_log_unbound' })
const INTERIM_ARMS = new Set([UNBOUND_ARM, JSON.stringify({ kind: 'legacy_pre_w1' })])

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

const armOf = (fact: object): unknown => ('armIdentity' in fact ? fact.armIdentity : undefined)

/**
 * The exchange-fact capsule as the live kernel judged it: when EVERY fact is the interim producer's `fact_log_unbound`
 * stamp, the copy without the stamps, read back by the production reader (hydration re-stamps a merely stripped arm;
 * only an unstamped capsule's decode mints the `legacy_pre_w1` marker). Any other capsule, including one that mixes
 * interim arms with an attested or otherwise unattested one, is returned as is and replays fail-closed.
 */
export function asLiveInterimCapsule(s: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const interim =
    s.armIdentitySchemaVersion !== undefined &&
    s.facts.length > 0 &&
    s.facts.every(f => JSON.stringify(armOf(f)) === UNBOUND_ARM)
  if (!interim) return s
  const { armIdentitySchemaVersion: _stamp, ...unstamped } = s
  const facts = s.facts.map(f => {
    const { armIdentity: _arm, ...fact } = f as typeof f & { armIdentity?: unknown }
    return fact
  })
  const preW1 = { ...unstamped, facts } as KernelInputSnapshotV1
  const read = parseKernelInputSnapshot(JSON.stringify(inlineKernelInputSnapshot(preW1)))
  if (read === null) throw new Error('KIS: the unstamped interim capsule does not read back')
  return read
}
